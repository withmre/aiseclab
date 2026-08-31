"""A transient database error must not strip whitelist protection.

`is_ip_whitelisted` is the highest-priority override in
`get_or_compute_ai_profile`: a True short-circuits to score 0 before any
computation and before any DB write. Returning False when the read *failed*
makes a transient fault indistinguishable from "not protected", and the
protected IP gets scored and persisted.

This is not hypothetical. On 2026-08-12 a six-second `disk I/O error` storm
produced 151 failed whitelist checks in production, past the three retries
`query_with_retry` already spends.
"""
import sqlite3

import pytest

from defensestack import ai_calibration
from defensestack.ai_calibration import (
    add_ip_to_whitelist,
    is_ip_whitelisted,
    remove_ip_from_whitelist,
)
from defensestack.database import init_db


PROTECTED = "203.0.113.200"
UNKNOWN = "203.0.113.201"


def _remembered() -> set:
    """The module's remembered positives, or an empty set on code without them.

    Reached through getattr on purpose: if this fixture referenced the symbol
    directly, reverting the fix would make every test in this file error on a
    missing attribute, which proves the tests need a new name rather than
    proving the behaviour changed. With this, the negative control fails on the
    assertions that matter.
    """
    return getattr(ai_calibration, "_KNOWN_WHITELISTED", set())


@pytest.fixture(autouse=True)
def clean_state():
    init_db()
    _remembered().clear()
    yield
    remove_ip_from_whitelist(PROTECTED)
    _remembered().clear()


def _break_reads(monkeypatch):
    """Make every whitelist read raise the exact production error."""

    def _boom(*args, **kwargs):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(ai_calibration, "query_with_retry", _boom)


def test_a_read_failure_keeps_a_known_whitelisted_ip_protected(monkeypatch):
    add_ip_to_whitelist(PROTECTED, reason="human pentester")
    assert is_ip_whitelisted(PROTECTED) is True

    _break_reads(monkeypatch)
    assert is_ip_whitelisted(PROTECTED) is True


def test_a_read_failure_on_an_unseen_ip_still_answers_false(monkeypatch):
    """Only a previously proven positive is held. Nothing is invented."""
    _break_reads(monkeypatch)
    assert is_ip_whitelisted(UNKNOWN) is False


def test_removing_an_ip_drops_the_protection_even_under_failure(monkeypatch):
    add_ip_to_whitelist(PROTECTED, reason="temporary")
    assert is_ip_whitelisted(PROTECTED) is True

    remove_ip_from_whitelist(PROTECTED)
    assert is_ip_whitelisted(PROTECTED) is False

    _break_reads(monkeypatch)
    assert is_ip_whitelisted(PROTECTED) is False


def test_a_successful_read_still_reflects_removal_by_another_writer(monkeypatch):
    """A row deleted outside this process must clear the remembered positive."""
    add_ip_to_whitelist(PROTECTED, reason="human pentester")
    assert is_ip_whitelisted(PROTECTED) is True

    conn = ai_calibration._get_connection()
    conn.execute("DELETE FROM ai_ip_whitelist WHERE ip = ?", (PROTECTED,))
    conn.commit()
    conn.close()

    assert is_ip_whitelisted(PROTECTED) is False
    _break_reads(monkeypatch)
    assert is_ip_whitelisted(PROTECTED) is False


def test_the_remembered_set_is_bounded_by_the_whitelist(monkeypatch):
    """Negative answers are not cached, so this cannot grow with attacker IPs."""
    for i in range(50):
        assert is_ip_whitelisted(f"198.51.100.{i}") is False
    assert _remembered() == set()
