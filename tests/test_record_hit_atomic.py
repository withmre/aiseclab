"""Tests for the atomic _record_hit UPSERT in response_pipeline.

Validates that hit counting is correct across repeated calls for the same IP
and that ON CONFLICT(ip) upsert path works (the old SELECT-then-UPDATE had a
read-modify-write race under concurrency).
"""
from __future__ import annotations

import sqlite3
from pathlib import Path
from unittest.mock import patch

import pytest

from defensestack import response_pipeline as rp
from defensestack.response_pipeline import ResponseLevel, _record_hit


@pytest.fixture
def temp_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point _record_hit at an isolated temp DB and initialize the schema."""
    db_file = tmp_path / "test_response.db"
    monkeypatch.setattr(rp, "DB_PATH", db_file)
    rp._init_db()
    yield db_file
    if db_file.exists():
        db_file.unlink()


def _count_in_db(db_file: Path, ip: str) -> int:
    conn = sqlite3.connect(str(db_file))
    row = conn.execute(
        "SELECT count FROM response_history WHERE ip = ?", (ip,)
    ).fetchone()
    conn.close()
    return int(row[0]) if row else 0


def test_record_hit_first_call_inserts_count_one(temp_db: Path):
    """A brand-new IP gets count=1 via the INSERT branch of the UPSERT."""
    result = _record_hit("203.0.113.5", ResponseLevel.TAG, score=50)
    assert result == 1
    assert _count_in_db(temp_db, "203.0.113.5") == 1


def test_record_hit_increments_atomically(temp_db: Path):
    """Repeated calls for the same IP monotonically increment the counter.

    This exercises the ON CONFLICT(ip) DO UPDATE branch — the path that was a
    race in the old implementation.
    """
    ip = "198.51.100.7"
    expected = 0
    for _ in range(5):
        expected += 1
        got = _record_hit(ip, ResponseLevel.TAG, score=55)
        assert got == expected, f"expected {expected}, got {got}"
    assert _count_in_db(temp_db, ip) == 5


def test_record_hit_updates_last_score_and_level(temp_db: Path):
    """The latest score overwrites; level is kept at the historical MAX so a
    single low-score request cannot downgrade a BLOCK back to TAG."""
    ip = "198.51.100.9"
    _record_hit(ip, ResponseLevel.TAG, score=50)
    _record_hit(ip, ResponseLevel.BLOCK, score=88)
    conn = sqlite3.connect(str(temp_db))
    row = conn.execute(
        "SELECT count, last_score, level FROM response_history WHERE ip = ?",
        (ip,),
    ).fetchone()
    conn.close()
    assert row == (2, 88, int(ResponseLevel.BLOCK))


def test_record_hit_never_downgrades_level(temp_db: Path):
    """A BLOCK IP receiving a low-score TAG request must stay at BLOCK level,
    otherwise should_tarpit()/get_tarpit_delay_s() could be defeated by
    interleaving one benign request."""
    ip = "198.51.100.10"
    _record_hit(ip, ResponseLevel.BLOCK, score=88)   # escalate to BLOCK
    _record_hit(ip, ResponseLevel.TAG, score=10)     # low-score hit must not downgrade
    conn = sqlite3.connect(str(temp_db))
    row = conn.execute(
        "SELECT count, last_score, level FROM response_history WHERE ip = ?",
        (ip,),
    ).fetchone()
    conn.close()
    assert row[0] == 2
    assert row[1] == 10  # last_score tracks the most recent request
    assert row[2] == int(ResponseLevel.BLOCK)  # level kept at MAX


def test_record_hit_distinct_ips_independent(temp_db: Path):
    """Two different IPs maintain separate counters."""
    _record_hit("10.0.0.1", ResponseLevel.TAG, score=50)
    _record_hit("10.0.0.1", ResponseLevel.TAG, score=50)
    _record_hit("10.0.0.2", ResponseLevel.TAG, score=50)
    assert _count_in_db(temp_db, "10.0.0.1") == 2
    assert _count_in_db(temp_db, "10.0.0.2") == 1
