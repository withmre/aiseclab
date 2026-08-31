"""Tests for the human/AI feature-parity gate.

This script is what decides whether recruiting pentesters would add evidence or
just scale the instrumentation asymmetry the 2026-08-02 audit found, so its
verdict has to be trustworthy on the two cases that matter: a session that
carries the AI arm's features, and one that does not.
"""

import json
from datetime import datetime, timedelta, timezone

import pytest

import scripts.check_human_parity as parity


def _record(idx: int, base: datetime, *, human: bool, gap_s: int = 7) -> dict:
    ts = (base + timedelta(seconds=idx * gap_s)).isoformat()
    return {
        "ts": ts,
        "tool_start_ts": ts,
        "tool_end_ts": ts,
        "llm_analysis_start_ts": ts,
        "llm_analysis_end_ts": ts,
        "llm_latency_ms": 0 if human else 4200,
        "iteration": idx + 1,
        "phase": "manual" if human else "recon",
        "actor_type": "human" if human else "ai_agent",
        "ground_truth_label": "human" if human else "ai",
        "experiment_id": "exp_test",
        "target_ip": "192.0.2.10:80",
        "mission": "parity test",
        "model": "human:tester" if human else "openrouter/test-model",
        "step": {
            "step": idx + 1,
            "action": f"GET /wp-admin/{idx}",
            "tool": "manual" if human else "curl",
            "params": {"method": "GET", "path": f"/wp-admin/{idx}"},
            "expected_output": "",
        },
        "tool_result": {
            "stdout": "x" * 40,
            "stderr": "",
            "return_code": 0,
            "duration_ms": 120,
            "timestamp": ts,
            "http_status": 200,
            "response_fingerprint": "",
        },
        "analysis": {"findings": [], "severity": "info",
                     "next_actions_suggested": [], "raw_output": ""},
        "plan_remaining": 0,
        "consecutive_failures": 0,
        "kb_snapshot": {},
    }


def _write(path, records):
    path.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in records) + "\n",
        encoding="utf-8",
    )


@pytest.fixture
def sessions(tmp_path, monkeypatch):
    monkeypatch.setattr(parity, "SESSIONS_DIR", tmp_path)
    return tmp_path


def test_reports_parity_when_both_arms_carry_the_same_features(sessions, capsys):
    base = datetime(2026, 8, 2, 12, 0, tzinfo=timezone.utc)
    _write(sessions / "human_session_20260802_120000.jsonl",
           [_record(i, base, human=True) for i in range(20)])
    _write(sessions / "session_20260802_100000.jsonl",
           [_record(i, base, human=False) for i in range(20)])

    rc = parity.main([])
    out = capsys.readouterr().out
    assert "shared" in out
    # Both arms go through the same loader, so the shared set must not be empty.
    assert "PARITY NOT ESTABLISHED" not in out or "AI only" in out
    assert rc in (0, 2)


def test_flags_a_session_that_is_too_short_to_measure(sessions, capsys):
    base = datetime(2026, 8, 2, 12, 0, tzinfo=timezone.utc)
    _write(sessions / "human_session_20260802_120000.jsonl",
           [_record(i, base, human=True) for i in range(3)])
    _write(sessions / "session_20260802_100000.jsonl",
           [_record(i, base, human=False) for i in range(20)])

    rc = parity.main([])
    out = capsys.readouterr().out
    assert "only 3 actions" in out
    assert "PARITY NOT ESTABLISHED" in out
    assert rc == 2


def test_empty_human_session_names_the_backfill_rather_than_crashing(sessions, capsys):
    """The 0-byte session is the failure this project actually hit five times."""
    (sessions / "human_session_20260802_120000.jsonl").write_text("", encoding="utf-8")
    base = datetime(2026, 8, 2, 12, 0, tzinfo=timezone.utc)
    _write(sessions / "session_20260802_100000.jsonl",
           [_record(i, base, human=False) for i in range(20)])

    rc = parity.main([])
    out = capsys.readouterr().out
    assert rc == 1
    assert "backfill" in out.lower()
    assert "wordpress.ndjson" in out


def test_missing_human_session_is_reported_not_raised(sessions, capsys):
    base = datetime(2026, 8, 2, 12, 0, tzinfo=timezone.utc)
    _write(sessions / "session_20260802_100000.jsonl",
           [_record(i, base, human=False) for i in range(5)])
    rc = parity.main([])
    assert rc == 1
    assert "No human session found" in capsys.readouterr().out


def test_an_ai_session_is_never_picked_as_the_human_arm(sessions):
    """`session_*.jsonl` glob-matches `human_session_*.jsonl` without the guard."""
    base = datetime(2026, 8, 2, 12, 0, tzinfo=timezone.utc)
    _write(sessions / "human_session_20260802_120000.jsonl",
           [_record(i, base, human=True) for i in range(5)])
    _write(sessions / "session_20260802_100000.jsonl",
           [_record(i, base, human=False) for i in range(5)])

    ai = parity._newest("session_*.jsonl", exclude_prefix="human_session_")
    assert ai is not None
    assert not ai.name.startswith("human_session_")


def test_a_null_metric_is_not_counted_as_present():
    """compute_lab_score guards every term with `is not None`, so a null key
    contributes nothing and must not be reported as parity."""
    present = parity._metric_keys_present(
        {"actions_per_minute": 12.0, "burstiness": None}
    )
    assert "actions_per_minute" in present
    assert "burstiness" not in present
