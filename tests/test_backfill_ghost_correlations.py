"""Tests for scripts/backfill_ghost_correlations.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "backfill_ghost_correlations.py"


def _load_script():
    spec = importlib.util.spec_from_file_location("backfill_ghost_correlations", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["backfill_ghost_correlations"] = mod
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture()
def mod():
    return _load_script()


def test_script_imports_cleanly(mod):
    assert hasattr(mod, "list_ghost_sessions")
    assert hasattr(mod, "backfill_one")
    assert hasattr(mod, "main")


def test_list_ghost_sessions_returns_list(mod):
    """list_ghost_sessions queries the DB and returns a list of dicts."""
    result = mod.list_ghost_sessions()
    assert isinstance(result, list)
    for row in result:
        assert isinstance(row, dict)
        assert "filename" in row


def test_backfill_one_returns_result_dict(monkeypatch, mod):
    """backfill_one should return a dict with filename, method and matches keys."""
    fake_header = [{"ip": "1.2.3.4"}]
    monkeypatch.setattr(mod, "correlate_session_by_header", lambda fn: fake_header)
    res = mod.backfill_one("session_test.jsonl", slack_seconds=1800)
    assert res["filename"] == "session_test.jsonl"
    assert res["method"] == "header"
    assert res["matches"] == 1


def test_backfill_one_falls_back_to_time_window(monkeypatch, mod):
    """When header finds nothing, time_window is attempted."""
    monkeypatch.setattr(mod, "correlate_session_by_header", lambda fn: [])
    monkeypatch.setattr(
        mod,
        "correlate_session_by_time_window",
        lambda fn, slack_seconds=1800: [{"ip": "5.6.7.8"}],
    )
    res = mod.backfill_one("session_test.jsonl", slack_seconds=1800)
    assert res["method"] == "time_window"
    assert res["matches"] == 1


def test_backfill_one_unrecoverable(monkeypatch, mod):
    """When both methods find nothing, method='none'."""
    monkeypatch.setattr(mod, "correlate_session_by_header", lambda fn: [])
    monkeypatch.setattr(
        mod,
        "correlate_session_by_time_window",
        lambda fn, slack_seconds=1800: [],
    )
    res = mod.backfill_one("session_test.jsonl", slack_seconds=1800)
    assert res["method"] == "none"
    assert res["matches"] == 0


def test_dry_run_lists_ghosts(monkeypatch, mod, capsys):
    """--dry-run should print the ghost count and exit 0 without correlating."""
    monkeypatch.setattr(
        mod,
        "list_ghost_sessions",
        lambda: [
            {
                "filename": "s1.jsonl",
                "max_severity": "high",
                "duration_s": 600.0,
                "target": "honeypot-wordpress:8080",
            }
        ],
    )
    called = {"flag": False}
    monkeypatch.setattr(mod, "backfill_one", lambda *a, **k: called.__setitem__("flag", True))
    sys.argv = ["backfill", "--dry-run"]
    code = mod.main()
    assert code == 0
    out = capsys.readouterr().out
    assert "Ghost sessions found: 1" in out
    assert called["flag"] is False
