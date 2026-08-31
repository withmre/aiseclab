"""Tests for scripts/purge_loopback_detection.py and prune_detection_logs."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "purge_loopback_detection.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("purge_loopback_detection", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["purge_loopback_detection"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def mod():
    return _load_script()


def test_script_imports_cleanly(mod):
    assert hasattr(mod, "count_loopback_rows")
    assert hasattr(mod, "purge_loopback_rows")
    assert hasattr(mod, "main")


def test_loopback_ip_list_covers_known_noise(mod):
    """The constant must cover the loopback variants that polluted the DB."""
    assert "127.0.0.1" in mod._LOOPBACK_IPS
    assert "::1" in mod._LOOPBACK_IPS
    assert "" in mod._LOOPBACK_IPS
    assert "localhost" in mod._LOOPBACK_IPS


def test_count_and_purge_roundtrip(mod, monkeypatch):
    """count_loopback_rows reflects what purge_loopback_rows will delete."""
    fake_rows = [
        {"id": 1, "src_ip": "127.0.0.1"},
        {"id": 2, "src_ip": ""},
        {"id": 3, "src_ip": "8.8.8.8"},
    ]

    class _FakeCursor:
        def __init__(self, rowcount):
            self.rowcount = rowcount

    class _FakeConn:
        def execute(self, query, params=()):
            if query.strip().upper().startswith("SELECT"):
                return type("R", (), {"fetchone": lambda self: (2,)})()
            return _FakeCursor(2)

        def commit(self):
            pass

        def close(self):
            pass

    monkeypatch.setattr(mod, "_get_connection", lambda: _FakeConn())
    assert mod.count_loopback_rows() == 2
    assert mod.purge_loopback_rows() == 2


def test_prune_detection_logs_uses_parameter_binding():
    """prune_detection_logs must bind days as a parameter, not string-format it."""
    import inspect

    from defensestack.database import prune_detection_logs

    src = inspect.getsource(prune_detection_logs)
    # The dangerous pattern (string formatting the days into SQL) must be gone.
    assert ".format(days)" not in src
    assert "'-{} days'" not in src


def test_prune_detection_logs_calls_with_parameter(monkeypatch):
    """The SQL passed to execute must use a placeholder, not interpolated text."""
    captured = {}

    class _FakeCursor:
        rowcount = 5

    def fake_execute(query, params=()):
        captured["query"] = query
        captured["params"] = params
        return _FakeCursor()

    class _FakeConn:
        def execute(self, query, params=()):
            return fake_execute(query, params)

        def commit(self):
            pass

        def close(self):
            pass

    import defensestack.database as db

    monkeypatch.setattr(db, "_get_connection", lambda: _FakeConn())
    result = db.prune_detection_logs(days=14)
    assert result == 5
    assert "?" in captured["query"]
    assert "-14 days" in captured["params"][0]


def test_prune_detection_logs_max_rows_cap(tmp_path, monkeypatch):
    """max_rows should delete the oldest rows beyond the cap."""
    import sqlite3

    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE detection_logs (id INTEGER PRIMARY KEY, timestamp TEXT)"
    )
    # Insert 10 rows (only id matters for the cap, timestamp in the future so
    # the days-based purge does not touch them).
    for i in range(1, 11):
        conn.execute(
            "INSERT INTO detection_logs (id, timestamp) VALUES (?, ?)",
            (i, "2099-01-01 00:00:00"),
        )
    conn.commit()
    conn.close()

    import defensestack.database as db

    monkeypatch.setattr(db, "_get_connection", lambda: sqlite3.connect(db_path))

    deleted = db.prune_detection_logs(days=7, max_rows=4)
    assert deleted == 6

    conn = sqlite3.connect(db_path)
    remaining = conn.execute("SELECT count(*) FROM detection_logs").fetchone()[0]
    ids = [r[0] for r in conn.execute("SELECT id FROM detection_logs ORDER BY id")]
    conn.close()
    assert remaining == 4
    # The oldest 6 (id 1-6) must be gone; id 7-10 kept.
    assert ids == [7, 8, 9, 10]


def test_prune_detection_logs_max_rows_zero_skips_cap(tmp_path, monkeypatch):
    """max_rows=0 means no cap, only the time-based purge runs."""
    import sqlite3

    db_path = tmp_path / "test.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE detection_logs (id INTEGER PRIMARY KEY, timestamp TEXT)"
    )
    for i in range(1, 6):
        conn.execute(
            "INSERT INTO detection_logs (id, timestamp) VALUES (?, ?)",
            (i, "2099-01-01 00:00:00"),
        )
    conn.commit()
    conn.close()

    import defensestack.database as db

    monkeypatch.setattr(db, "_get_connection", lambda: sqlite3.connect(db_path))
    deleted = db.prune_detection_logs(days=7, max_rows=0)
    assert deleted == 0
