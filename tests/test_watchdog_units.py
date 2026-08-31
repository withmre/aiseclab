"""Unit tests for the watchdog's systemd/deploy freshness checks.

No real `systemctl` is ever invoked: `subprocess.run` is replaced by a fake that
replays recorded command output, so the suite behaves the same on the Debian VPS
and on a Windows dev box where systemd does not exist.
"""
from __future__ import annotations

import subprocess
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from defensestack import watchdog


# Real `systemctl --failed --no-legend --plain` output captured on the VPS.
FAILED_SAMPLE = (
    "aisec-health-probe.service           loaded failed failed AISecLab out-of-process liveness probe\n"
    "systemd-networkd-wait-online.service loaded failed failed Wait for Network to be Configured\n"
)


class FakeSystemctl:
    """Stand-in for subprocess.run that answers systemctl queries."""

    def __init__(self, failed: str = "", show: str = "", returncode: int = 0, raises: Exception | None = None):
        self.failed = failed
        self.show = show
        self.returncode = returncode
        self.raises = raises
        self.calls: list[tuple[list[str], object]] = []

    def __call__(self, argv, capture_output=None, text=None, timeout=None):
        self.calls.append((list(argv), timeout))
        if self.raises is not None:
            raise self.raises
        stdout = ""
        if argv[0] == "systemctl":
            stdout = self.show if "show" in argv else self.failed
        return SimpleNamespace(returncode=self.returncode, stdout=stdout, stderr="")


def local_stamp(seconds_ago: float) -> str:
    """A systemd human timestamp N seconds in the past, host-local zone."""
    when = datetime.now() - timedelta(seconds=seconds_ago)
    return when.strftime("%a %Y-%m-%d %H:%M:%S CEST")


def show_block(unit: str, load_state: str, last_trigger: str) -> str:
    # systemd emits the properties in its own order, not the requested one.
    return f"LastTriggerUSec={last_trigger}\nId={unit}\nLoadState={load_state}\n"


def show_output(*blocks: str) -> str:
    return "\n".join(blocks)


@pytest.fixture(autouse=True)
def reset_watchdog_state(monkeypatch):
    watchdog.reset_alert_rotation()
    monkeypatch.setattr(watchdog, "_DEPLOY_TAIL_FINGERPRINT", None)
    monkeypatch.setattr(watchdog, "_DEPLOY_LAST_STAMP", None)
    yield
    watchdog.reset_alert_rotation()


# Failed unit sweep


def test_failed_project_unit_alerts_with_per_unit_key(monkeypatch):
    fake = FakeSystemctl(failed=FAILED_SAMPLE)
    monkeypatch.setattr(subprocess, "run", fake)

    out = watchdog.check_failed_project_units()

    assert out is not None
    message, key, severity = out
    assert "aisec-health-probe.service" in message
    assert key == "wd_failed_unit_aisec-health-probe.service"
    assert severity == "warning"  # distinct from the explicit units' "critical"
    # Non-project units are somebody else's problem.
    assert "systemd-networkd-wait-online" not in message
    # One sweep per tick, and it must never hang the daemon thread.
    assert len(fake.calls) == 1
    assert fake.calls[0][1] is not None


def test_clean_systemctl_output_produces_no_alert(monkeypatch):
    fake = FakeSystemctl(failed="")
    monkeypatch.setattr(subprocess, "run", fake)
    assert watchdog.check_failed_project_units() is None


def test_generic_sweep_skips_units_covered_by_explicit_check(monkeypatch):
    """defensestack.service must not be reported twice in the same tick."""
    failed = (
        "defensestack.service loaded failed failed AISecLab SIEM\n"
        "port-monitor.service loaded failed failed Port monitor\n"
    )
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(failed=failed))
    monkeypatch.setattr(watchdog, "_systemctl_state", lambda unit: "failed")

    explicit = watchdog.check_systemd_units()
    generic = watchdog.check_failed_project_units()

    assert explicit is not None and explicit[1] == "wd_unit_defensestack.service"
    assert explicit[2] == "critical"
    assert generic is None


def test_two_failed_units_rotate_instead_of_masking(monkeypatch):
    """A permanently failed unit must not hide a second one for an hour."""
    failed = (
        "aisec-netblock.service loaded failed failed Apply network blocks\n"
        "aisec-webhook.service  loaded failed failed Deploy webhook\n"
    )
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(failed=failed))

    first = watchdog.check_failed_project_units()
    second = watchdog.check_failed_project_units()
    third = watchdog.check_failed_project_units()

    assert first is not None and second is not None
    assert {first[1], second[1]} == {
        "wd_failed_unit_aisec-netblock.service",
        "wd_failed_unit_aisec-webhook.service",
    }
    assert "1 other project unit(s) also failed" in first[0]
    assert third is None  # both keys now cooling down


def test_failed_sweep_silent_when_systemctl_missing(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(raises=FileNotFoundError("systemctl")))
    assert watchdog.check_failed_project_units() is None


def test_failed_sweep_silent_on_timeout(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        FakeSystemctl(raises=subprocess.TimeoutExpired(cmd="systemctl", timeout=5)),
    )
    assert watchdog.check_failed_project_units() is None


def test_failed_sweep_silent_on_non_zero_exit(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(failed="garbage", returncode=1))
    assert watchdog.check_failed_project_units() is None


# Timer freshness


def test_stale_timer_alerts(monkeypatch):
    fake = FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "loaded", local_stamp(600)),
        show_block("aisec-log-centralizer.timer", "loaded", local_stamp(30)),
        show_block("aisec-db-backup.timer", "loaded", local_stamp(3600)),
        show_block("aisec-db-vacuum.timer", "loaded", local_stamp(86400)),
    ))
    monkeypatch.setattr(subprocess, "run", fake)

    out = watchdog.check_stale_timers()

    assert out is not None
    message, key, severity = out
    assert key == "wd_timer_stale_aisec-health-probe.timer"  # 10 min > 3 x 30 s
    assert "aisec-health-probe.timer" in message
    assert severity == "warning"
    # All timers are read in a single systemctl call, with a timeout.
    assert len(fake.calls) == 1
    assert fake.calls[0][1] is not None


def test_fresh_timers_produce_no_alert(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "loaded", local_stamp(20)),
        show_block("aisec-log-centralizer.timer", "loaded", local_stamp(45)),
        show_block("aisec-db-backup.timer", "loaded", local_stamp(3600)),
        show_block("aisec-db-vacuum.timer", "loaded", local_stamp(86400)),
    )))
    assert watchdog.check_stale_timers() is None


def test_timer_never_triggered_is_silent(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "loaded", ""),
        show_block("aisec-log-centralizer.timer", "loaded", "n/a"),
    )))
    assert watchdog.check_stale_timers() is None


def test_timer_not_installed_is_silent(monkeypatch):
    """A host that never installed the timer is not a stale timer."""
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "not-found", ""),
    )))
    assert watchdog.check_stale_timers() is None


def test_timer_unparseable_timestamp_is_silent(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "loaded", "whenever it feels like it"),
    )))
    assert watchdog.check_stale_timers() is None


def test_timer_check_silent_when_systemctl_missing(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(raises=FileNotFoundError("systemctl")))
    assert watchdog.check_stale_timers() is None


def test_timer_check_silent_on_timeout(monkeypatch):
    monkeypatch.setattr(
        subprocess, "run",
        FakeSystemctl(raises=subprocess.TimeoutExpired(cmd="systemctl", timeout=8)),
    )
    assert watchdog.check_stale_timers() is None


def test_parse_systemd_timestamp_accepts_unix_form():
    parsed = watchdog._parse_systemd_timestamp("@1753994018")
    assert parsed == datetime.fromtimestamp(1753994018, tz=timezone.utc)
    assert watchdog._parse_systemd_timestamp("@0") is None
    assert watchdog._parse_systemd_timestamp("") is None


def test_parse_systemd_timestamp_accepts_utc_human_form():
    parsed = watchdog._parse_systemd_timestamp("Fri 2026-07-31 22:33:38 UTC")
    assert parsed == datetime(2026, 7, 31, 22, 33, 38, tzinfo=timezone.utc)


def test_stale_timers_rotate_between_units(monkeypatch):
    monkeypatch.setattr(subprocess, "run", FakeSystemctl(show=show_output(
        show_block("aisec-health-probe.timer", "loaded", local_stamp(600)),
        show_block("aisec-log-centralizer.timer", "loaded", local_stamp(600)),
    )))
    first = watchdog.check_stale_timers()
    second = watchdog.check_stale_timers()
    third = watchdog.check_stale_timers()
    assert first is not None and second is not None
    assert first[1] != second[1]
    assert third is None


# Deploy freshness


def write_deploy_log(path, stamp: datetime, extra_lines: int = 0) -> str:
    lines = [f"[{(stamp - timedelta(seconds=i + 1)).isoformat()}] Deploy step {i}" for i in range(extra_lines)]
    # deploy.sh interleaves raw journalctl output that carries no [ISO] prefix.
    lines.append("Jul 30 22:05:35 vmi3257876 defensestack[1317110]: INFO: /health 200 OK")
    lines.append(f"[{stamp.isoformat()}] Deployment finished successfully.")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return str(path)


def test_stale_deploy_log_alerts(monkeypatch, tmp_path):
    log = tmp_path / "deploy.log"
    write_deploy_log(log, datetime.now().astimezone() - timedelta(days=21), extra_lines=5)
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)

    out = watchdog.check_deploy_freshness()

    assert out is not None
    message, key, severity = out
    assert key == "wd_deploy_stale"
    assert severity == "warning"
    assert "21.0 days" in message


def test_fresh_deploy_log_produces_no_alert(monkeypatch, tmp_path):
    log = tmp_path / "deploy.log"
    write_deploy_log(log, datetime.now().astimezone() - timedelta(hours=6), extra_lines=3)
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)
    assert watchdog.check_deploy_freshness() is None


def test_deploy_log_boundary_uses_module_constant(monkeypatch, tmp_path):
    """The staleness window is DEPLOY_STALE_DAYS, not a hard-coded number."""
    log = tmp_path / "deploy.log"
    write_deploy_log(log, datetime.now().astimezone() - timedelta(days=3))
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)

    assert watchdog.DEPLOY_STALE_DAYS == 7
    assert watchdog.check_deploy_freshness() is None

    monkeypatch.setattr(watchdog, "DEPLOY_STALE_DAYS", 1)
    monkeypatch.setattr(watchdog, "_DEPLOY_TAIL_FINGERPRINT", None)
    assert watchdog.check_deploy_freshness() is not None


def test_missing_deploy_log_produces_no_alert(monkeypatch, tmp_path):
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", tmp_path / "absent.log")
    assert watchdog.check_deploy_freshness() is None


def test_deploy_log_without_timestamps_produces_no_alert(monkeypatch, tmp_path):
    log = tmp_path / "deploy.log"
    log.write_text("no bracketed timestamps here\nnor here\n", encoding="utf-8")
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)
    assert watchdog.check_deploy_freshness() is None


def test_deploy_check_reads_only_a_bounded_tail(monkeypatch, tmp_path):
    """logs/deploy.log is ~6 MB and this runs every minute: tail only."""
    from defensestack import soc_analyzer

    log = tmp_path / "deploy.log"
    stale = datetime.now().astimezone() - timedelta(days=400)
    fresh = datetime.now().astimezone() - timedelta(minutes=5)
    padding = "\n".join(f"[{stale.isoformat()}] ancient line {i}" for i in range(20000))
    log.write_text(padding + f"\n[{fresh.isoformat()}] Deployment finished successfully.\n", encoding="utf-8")
    assert log.stat().st_size > watchdog._DEPLOY_TAIL_BYTES

    seen: list[int] = []
    real_tail = soc_analyzer._iter_tail_lines

    def spy(path, max_bytes):
        seen.append(max_bytes)
        return real_tail(path, max_bytes)

    monkeypatch.setattr(soc_analyzer, "_iter_tail_lines", spy)
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)

    assert watchdog.check_deploy_freshness() is None  # newest entry is recent
    assert seen == [watchdog._DEPLOY_TAIL_BYTES]
    assert seen[0] < log.stat().st_size


def test_deploy_tail_reparsed_only_when_file_changes(monkeypatch, tmp_path):
    from defensestack import soc_analyzer

    log = tmp_path / "deploy.log"
    write_deploy_log(log, datetime.now().astimezone() - timedelta(days=30))
    monkeypatch.setattr(watchdog, "DEPLOY_LOG_PATH", log)

    parses: list[str] = []
    real_tail = soc_analyzer._iter_tail_lines

    def spy(path, max_bytes):
        parses.append(str(path))
        return real_tail(path, max_bytes)

    monkeypatch.setattr(soc_analyzer, "_iter_tail_lines", spy)

    watchdog.check_deploy_freshness()
    watchdog.check_deploy_freshness()
    watchdog.check_deploy_freshness()

    assert len(parses) == 1


# Registration


def test_new_checks_are_registered():
    for check in (
        watchdog.check_failed_project_units,
        watchdog.check_stale_timers,
        watchdog.check_deploy_freshness,
    ):
        assert check in watchdog._ALL_CHECKS
    # The explicit per-unit check keeps its own slot and its own severity.
    assert watchdog.check_systemd_units in watchdog._ALL_CHECKS
