"""Unit tests for defensestack.watchdog and defensestack.alerting.

Webhook calls are blocked by clearing the env vars per fixture so we never
hit a real Discord/Slack endpoint during tests.
"""
from __future__ import annotations

from unittest.mock import patch, MagicMock

import pytest


@pytest.fixture(autouse=True)
def isolate_env(monkeypatch):
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    from defensestack import alerting
    alerting.reset_alert_cache()
    yield
    alerting.reset_alert_cache()


def test_send_alert_no_webhook_configured():
    from defensestack.alerting import send_alert
    assert send_alert("test", key="k1") is False


def test_send_alert_cooldown(monkeypatch):
    """Two alerts with same key inside cooldown — second is suppressed."""
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/hook")
    from defensestack import alerting

    captured: list[bytes] = []

    class FakeReq:
        def __init__(self, *a, **kw):
            captured.append(kw.get("data", b""))
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b""

    with patch("defensestack.alerting._urllib_req.urlopen", side_effect=lambda req, timeout: FakeReq(data=req.data)):
        first = alerting.send_alert("hello", key="k_cool")
        second = alerting.send_alert("hello again", key="k_cool")
    assert first is True
    assert second is False  # cooldown blocked the second


def test_send_alert_uses_slack_format_when_url_matches(monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://hooks.slack.com/services/xx/yy/zz")
    from defensestack import alerting

    captured: list[bytes] = []
    real_urlopen = MagicMock()
    real_urlopen.return_value.__enter__ = MagicMock(return_value=MagicMock(read=lambda: b""))
    real_urlopen.return_value.__exit__ = MagicMock(return_value=None)

    def fake_urlopen(req, timeout):
        captured.append(req.data)
        return real_urlopen.return_value

    with patch("defensestack.alerting._urllib_req.urlopen", fake_urlopen):
        ok = alerting.send_alert("slack-bound message", key="k_slack")
    assert ok is True
    assert b'"text"' in captured[0]


def test_send_alert_routes_critical_to_dedicated_webhook(monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/l1")
    monkeypatch.setenv("DISCORD_WEBHOOK_URL_CRITICAL", "https://discord.example/crit")
    from defensestack import alerting

    seen_urls: list[str] = []

    class FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b""

    def fake_urlopen(req, timeout):
        seen_urls.append(req.full_url)
        return FakeResp()

    with patch("defensestack.alerting._urllib_req.urlopen", fake_urlopen):
        ok = alerting.send_alert("critical message", key="k_crit", severity="critical")

    assert ok is True
    assert seen_urls == ["https://discord.example/crit"]


def test_send_alert_routes_warning_to_default_webhook(monkeypatch):
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/l1")
    monkeypatch.setenv("DISCORD_WEBHOOK_URL_CRITICAL", "https://discord.example/crit")
    from defensestack import alerting

    seen_urls: list[str] = []

    class FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b""

    def fake_urlopen(req, timeout):
        seen_urls.append(req.full_url)
        return FakeResp()

    with patch("defensestack.alerting._urllib_req.urlopen", fake_urlopen):
        ok = alerting.send_alert("warning message", key="k_warn", severity="warning")

    assert ok is True
    assert seen_urls == ["https://discord.example/l1"]


def test_check_disk_under_threshold():
    from defensestack import watchdog
    fake = MagicMock(used=10, total=100, free=90)  # 10% used
    with patch("defensestack.watchdog.shutil.disk_usage", return_value=fake):
        assert watchdog.check_disk() is None


def test_check_disk_critical():
    from defensestack import watchdog
    fake = MagicMock(used=95, total=100, free=5)
    with patch("defensestack.watchdog.shutil.disk_usage", return_value=fake):
        out = watchdog.check_disk()
    assert out is not None
    msg, key, sev = out
    assert sev == "critical"
    assert "95.0%" in msg
    assert key == "wd_disk_90"


def test_check_event_loop_heartbeat_fresh_is_healthy():
    from defensestack import watchdog, loop_heartbeat
    loop_heartbeat.reset()
    loop_heartbeat.beat()  # fresh tick
    assert watchdog.check_event_loop_heartbeat() is None


def test_check_event_loop_heartbeat_none_before_start():
    from defensestack import watchdog, loop_heartbeat
    loop_heartbeat.reset()  # never beaten (early boot)
    assert watchdog.check_event_loop_heartbeat() is None


def test_check_event_loop_heartbeat_stale_fires_critical(monkeypatch):
    from defensestack import watchdog, loop_heartbeat
    loop_heartbeat.reset()
    loop_heartbeat.beat()
    # Simulate the loop having stalled well past the threshold.
    monkeypatch.setattr(watchdog, "WATCHDOG_LOOP_STALL_S", 30)
    stalled = loop_heartbeat.seconds_since_beat() + 120

    def _fake_gap():
        return stalled

    monkeypatch.setattr(loop_heartbeat, "seconds_since_beat", _fake_gap)
    out = watchdog.check_event_loop_heartbeat()
    assert out is not None
    msg, key, sev = out
    assert sev == "critical"
    assert key == "wd_loop_stall"
    assert "stalled" in msg.lower()


def test_event_loop_heartbeat_beat_advances():
    from defensestack import loop_heartbeat
    loop_heartbeat.reset()
    assert loop_heartbeat.seconds_since_beat() is None
    loop_heartbeat.beat()
    gap = loop_heartbeat.seconds_since_beat()
    assert gap is not None and gap >= 0.0
    assert loop_heartbeat.last_beat_wall() is not None


def test_check_systemd_units_failed_unit():
    from defensestack import watchdog
    with patch("defensestack.watchdog._systemctl_state", side_effect=lambda u: "failed" if u == "defensestack.service" else "active"):
        out = watchdog.check_systemd_units()
    assert out is not None
    assert "defensestack.service" in out[0]
    assert out[2] == "critical"


def test_check_docker_containers_all_up():
    from defensestack import watchdog
    with patch("defensestack.watchdog._docker_running", return_value=True):
        assert watchdog.check_docker_containers() is None


def test_check_docker_containers_one_down():
    from defensestack import watchdog
    def fake(name):
        return name != "aisec-honeypot-wp"
    with patch("defensestack.watchdog._docker_running", side_effect=fake):
        out = watchdog.check_docker_containers()
    assert out is not None
    assert "aisec-honeypot-wp" in out[0]


def test_check_oom_kills_with_match():
    from defensestack import watchdog
    fake_dmesg = MagicMock(returncode=0, stdout="kernel: Out of memory: Killed process 1234 (uvicorn)")
    with patch("defensestack.watchdog.subprocess.run", return_value=fake_dmesg):
        out = watchdog.check_oom_kills()
    assert out is not None
    assert "OOM" in out[0]


def test_send_alert_truncates_oversize_message(monkeypatch):
    """Discord rejects content >2000 chars — the helper trims pre-encode."""
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/hook")
    from defensestack import alerting

    captured: list[bytes] = []

    class FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b""

    def fake_urlopen(req, timeout):
        captured.append(req.data)
        return FakeResp()

    huge = "X" * 5000
    with patch("defensestack.alerting._urllib_req.urlopen", fake_urlopen):
        ok = alerting.send_alert(huge, key="k_huge")
    assert ok is True
    body = captured[0].decode()
    # JSON-encoded payload must stay well under 2KB
    assert len(body) <= 2100
    assert "..." in body  # truncation marker


def test_send_alert_handles_newlines_and_quotes(monkeypatch):
    """Multi-line + quote-laden messages must produce valid JSON."""
    import json as _json
    monkeypatch.setenv("DISCORD_WEBHOOK_URL", "https://discord.example/hook")
    from defensestack import alerting

    captured: list[bytes] = []

    class FakeResp:
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def read(self): return b""

    def fake_urlopen(req, timeout):
        captured.append(req.data)
        return FakeResp()

    weird = 'line1\nline2 with "quotes" and \\backslash and \t tab'
    with patch("defensestack.alerting._urllib_req.urlopen", fake_urlopen):
        ok = alerting.send_alert(weird, key="k_weird")
    assert ok is True
    # Round-trip: payload must parse back without error
    parsed = _json.loads(captured[0])
    assert "content" in parsed
    assert "line1" in parsed["content"]
    assert "quotes" in parsed["content"]


def test_run_all_checks_once_does_not_raise(monkeypatch):
    """End-to-end: call run_all_checks_once with all checks neutered to None.
    The point is to verify the safe-runner swallows individual exceptions."""
    monkeypatch.delenv("DISCORD_WEBHOOK_URL", raising=False)
    from defensestack import watchdog
    # Replace every check with one that raises — the loop must not crash.
    bombs = [lambda: (_ for _ in ()).throw(RuntimeError("boom"))] * 5
    with patch("defensestack.watchdog._ALL_CHECKS", bombs):
        fired = watchdog.run_all_checks_once()
    assert fired == []


# ── Bug G: _safe_run backoff ──────────────────────────────────────────

def test_safe_run_backoff_after_3_failures():
    """After _CHECK_BACKOFF_THRESHOLD consecutive crashes the check is skipped."""
    from defensestack import watchdog

    calls: list[int] = [0]

    def always_crashes():
        calls[0] += 1
        raise RuntimeError("bang")

    # Isolate: clear any prior state for this function
    check_id = id(always_crashes)
    watchdog._CHECK_FAIL_COUNTS.pop(check_id, None)
    watchdog._CHECK_BACKOFF_UNTIL.pop(check_id, None)

    threshold = watchdog._CHECK_BACKOFF_THRESHOLD
    for _ in range(threshold):
        watchdog._safe_run(always_crashes)

    assert calls[0] == threshold
    # Next call must be backed off — function not called
    watchdog._safe_run(always_crashes)
    assert calls[0] == threshold  # no additional call


def test_safe_run_backoff_resets_on_success():
    """A successful call after failures clears the consecutive-failure counter."""
    from defensestack import watchdog

    def good():
        return None

    check_id = id(good)
    watchdog._CHECK_FAIL_COUNTS[check_id] = 2
    watchdog._CHECK_BACKOFF_UNTIL.pop(check_id, None)

    watchdog._safe_run(good)

    assert check_id not in watchdog._CHECK_FAIL_COUNTS
    assert check_id not in watchdog._CHECK_BACKOFF_UNTIL


def test_safe_run_uses_qualname_for_anonymous(caplog):
    """Crash message includes the check's __qualname__, not '<lambda>'."""
    import logging
    from defensestack import watchdog

    def named_crasher():
        raise ValueError("oops")

    check_id = id(named_crasher)
    watchdog._CHECK_FAIL_COUNTS.pop(check_id, None)
    watchdog._CHECK_BACKOFF_UNTIL.pop(check_id, None)

    with caplog.at_level(logging.WARNING, logger="defensestack.watchdog"):
        watchdog._safe_run(named_crasher)

    assert "named_crasher" in caplog.text
