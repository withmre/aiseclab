"""
watchdog.py: background daemon that fires Discord/Slack alerts when the
VPS is unhealthy.

Runs every WATCHDOG_INTERVAL seconds (default 60). Each check returns either
None (healthy) or `(message, key, severity)` to alert. Cooldown is enforced
in `defensestack.alerting.send_alert` (1h per key) so a stuck condition
emits one alert per hour, not one per loop.

Checks shipped:
  - disk usage > 85%
  - RAM usage > 90%
  - SIEM /health latency over threshold
  - event-loop starvation via the in-process heartbeat
  - defensestack.service / port-monitor.service systemd state
  - any other failed project systemd unit (aisec-*, rd-runner, …)
  - project systemd timers that stopped firing
  - no deploy recorded in logs/deploy.log for DEPLOY_STALE_DAYS
  - aisec-honeypot-wp Docker container running
  - OOM kills in dmesg (last 5 min)
  - SQLite "database is locked" errors in logs/defensestack.log
  - honeypot scan storm (5 min spike vs prior 30 min baseline)
  - CTI quota exhaustion (AbuseIPDB/Shodan above warning thresholds)
  - no agent sessions in last 24h
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Callable

import urllib.error as _urllib_err
import urllib.request as _urllib_req

from defensestack.alerting import send_alert
from project_paths import get_data_disk_path, honeypot_log_path

logger = logging.getLogger(__name__)

WATCHDOG_INTERVAL = int(os.getenv("WATCHDOG_INTERVAL_SECONDS", "60"))
# Health probe target. Prefer an explicit WATCHDOG_HEALTH_URL; otherwise build
# it from AISEC_SIEM_PORT. With neither set there is no admin port to probe, so
# leave it None and let check_siem_latency skip cleanly instead of paging every
# loop on an empty URL.
_SIEM_PORT = os.getenv("AISEC_SIEM_PORT")
SIEM_HEALTH_URL = os.getenv("WATCHDOG_HEALTH_URL") or (
    f"http://localhost:{_SIEM_PORT}/health" if _SIEM_PORT else None
)
SIEM_LATENCY_THRESHOLD_MS = int(os.getenv("WATCHDOG_LATENCY_MS", "3000"))

_LATENCY_HIST: list[float] = []  # last N latency samples for hysteresis
_LATENCY_HIST_MAX = 5
_SIEM_HEALTH_SKIP_WARNED = False  # log the "no probe URL configured" warning once

# Cache the last "scan storm" baseline so we don't re-scan the whole NDJSON
# every minute. Refreshed when the file mtime advances.
_HP_BURST_LAST_SIZE = 0
_HP_BURST_LAST_BASELINE: float = 0.0

# Systemd units owned by this project. The generic sweep alerts on any failed
# unit whose name starts with one of these prefixes; _EXPLICIT_UNITS are left
# to check_systemd_units, which reports them at its own (higher) severity.
_PROJECT_UNIT_PREFIXES = ("aisec-", "defensestack", "port-monitor", "rd-runner")
_EXPLICIT_UNITS = ("defensestack.service", "port-monitor.service")

# Project timers and their nominal firing interval in seconds (from the
# deploy/*.timer units). A timer is stale once its last trigger is older than
# _TIMER_STALE_FACTOR × that interval, which tolerates RandomizedDelaySec and
# a missed run without going quiet on a timer that genuinely stopped.
_WATCHED_TIMERS: dict[str, int] = {
    "aisec-health-probe.timer": 30,          # OnUnitActiveSec=30
    "aisec-log-centralizer.timer": 60,       # OnUnitActiveSec=60s
    "aisec-db-backup.timer": 24 * 3600,      # OnCalendar daily
    "aisec-db-vacuum.timer": 31 * 24 * 3600, # OnCalendar monthly
}
_TIMER_STALE_FACTOR = 3

# Deploy freshness. The webhook can stop accepting GitHub deliveries without
# anything else going red; the SIEM just quietly keeps running old code.
DEPLOY_LOG_PATH = Path(os.getenv("WATCHDOG_DEPLOY_LOG", "logs/deploy.log"))
DEPLOY_STALE_DAYS = int(os.getenv("WATCHDOG_DEPLOY_STALE_DAYS", "7"))
_DEPLOY_TAIL_BYTES = 256 * 1024  # deploy.log is ~6 MB; only the tail is read

_DEPLOY_TAIL_FINGERPRINT: tuple[str, float, int] | None = None
_DEPLOY_LAST_STAMP: datetime | None = None

# Alert rotation state (dedupe key → monotonic time of the last report)
_ALERT_ROTATION: dict[str, float] = {}
_ROTATION_COOLDOWN_S = 3600  # mirrors the per-key cooldown in send_alert

# Check backoff state

_CHECK_FAIL_COUNTS: dict[int, int] = {}     # id(check) → consecutive failures
_CHECK_BACKOFF_UNTIL: dict[int, float] = {} # id(check) → monotonic time to resume
_CHECK_BACKOFF_THRESHOLD = 3                # start backoff after this many consecutive failures
_CHECK_MAX_BACKOFF_S = 4 * 3600            # cap backoff at 4 hours


# Helpers


def _safe_run(check: Callable[[], tuple[str, str, str] | None]) -> tuple[str, str, str] | None:
    """Run a check, swallow exceptions so the loop never dies.

    Backs off exponentially after _CHECK_BACKOFF_THRESHOLD consecutive failures
    (cap: _CHECK_MAX_BACKOFF_S). Uses id(check) to avoid collisions between
    checks that share a __qualname__ (e.g. lambdas).
    """
    check_id = id(check)
    check_name = getattr(check, "__qualname__", repr(check))
    now = time.monotonic()

    if now < _CHECK_BACKOFF_UNTIL.get(check_id, 0.0):
        return None

    try:
        result = check()
        _CHECK_FAIL_COUNTS.pop(check_id, None)
        _CHECK_BACKOFF_UNTIL.pop(check_id, None)
        return result
    except Exception as exc:
        count = _CHECK_FAIL_COUNTS.get(check_id, 0) + 1
        _CHECK_FAIL_COUNTS[check_id] = count
        logger.warning(
            f"Watchdog check '{check_name}' crashed (attempt #{count}): {exc}",
            exc_info=True,
        )
        if count >= _CHECK_BACKOFF_THRESHOLD:
            delay = min(
                2 ** (count - _CHECK_BACKOFF_THRESHOLD) * WATCHDOG_INTERVAL,
                _CHECK_MAX_BACKOFF_S,
            )
            _CHECK_BACKOFF_UNTIL[check_id] = now + delay
            logger.warning(
                f"Watchdog check '{check_name}' backing off {delay:.0f}s "
                f"(consecutive failures={count})"
            )
        return None


def _systemctl_state(unit: str) -> str:
    try:
        out = subprocess.run(
            ["systemctl", "is-active", unit],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() or out.stderr.strip()
    except Exception:
        return "unknown"


def _systemctl(*args: str, timeout: int = 5) -> str | None:
    """Run a read-only systemctl query, return stdout or None when unusable.

    A missing binary (dev machines), a host without systemd, a timeout or a
    non-zero exit all mean "we cannot know". Every caller must then stay silent:
    the point of these checks is to catch a real outage, and a monitor that
    pages because `systemctl` is absent gets muted, which is how the outage goes
    unnoticed in the first place.
    """
    try:
        out = subprocess.run(
            ["systemctl", *args],
            capture_output=True, text=True, timeout=timeout,
        )
    except Exception:
        return None
    if out.returncode != 0:
        return None
    return out.stdout


def _next_to_report(keys: list[str]) -> str | None:
    """Pick which of several simultaneous problems to surface this tick.

    A check returns at most one alert per tick and send_alert deduplicates per
    key for an hour, so returning the same key every tick would mask every other
    broken unit for as long as the first one stays broken. Rotate instead:
    surface the key that has waited longest, remember it, and let the next tick
    move on to the next problem. Returns None when everything is still cooling
    down.
    """
    now = time.monotonic()
    fresh = [k for k in keys if now - _ALERT_ROTATION.get(k, float("-inf")) >= _ROTATION_COOLDOWN_S]
    if not fresh:
        return None
    chosen = min(fresh, key=lambda k: _ALERT_ROTATION.get(k, float("-inf")))
    _ALERT_ROTATION[chosen] = now
    return chosen


def reset_alert_rotation() -> None:
    """Forget which keys were already surfaced (tests, manual re-arm)."""
    _ALERT_ROTATION.clear()


def _failed_project_units() -> list[str]:
    """Names of the failed systemd units that belong to this project."""
    out = _systemctl("--failed", "--no-legend", "--plain")
    if not out:
        return []
    units: list[str] = []
    for line in out.splitlines():
        # "unit.service loaded failed failed Description". --plain drops the
        # leading bullet, but strip it anyway in case a host renders one.
        fields = line.strip().lstrip("●*").strip().split()
        if not fields:
            continue
        name = fields[0]
        if name.startswith(_PROJECT_UNIT_PREFIXES) and name not in units:
            units.append(name)
    return units


def _unit_properties(units: list[str], properties: list[str]) -> dict[str, dict[str, str]]:
    """Read systemd properties for several units in one call, keyed by unit.

    `systemctl show` emits one blank-line separated block per unit, in an
    unspecified property order, so the blocks are keyed by their own Id rather
    than by request position. Unknown units come back with LoadState=not-found
    instead of an error.
    """
    args = ["show", *units, "--property=Id", *[f"--property={p}" for p in properties]]
    out = _systemctl(*args, timeout=8)
    if not out:
        return {}
    states: dict[str, dict[str, str]] = {}
    for block in out.split("\n\n"):
        props: dict[str, str] = {}
        for line in block.splitlines():
            key, sep, value = line.partition("=")
            if sep:
                props[key.strip()] = value.strip()
        unit = props.get("Id")
        if unit:
            states[unit] = props
    return states


_SYSTEMD_UNIX_TS_RE = re.compile(r"^@(\d+)")
_SYSTEMD_HUMAN_TS_RE = re.compile(r"(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})(?:\.\d+)?\s*(\S+)?$")


def _parse_systemd_timestamp(value: str) -> datetime | None:
    """Turn a systemctl timestamp into an aware datetime, or None.

    Handles both renderings systemd can emit: the default human form
    ("Fri 2026-07-31 22:33:38 CEST") and the --timestamp=unix form
    ("@1753994018"). Returns None for "never triggered" (empty value, `n/a`,
    epoch 0) and for anything unparseable, so an unexpected format degrades to
    silence rather than to a false page.
    """
    value = (value or "").strip()
    if not value or value in ("n/a", "0", "@0"):
        return None

    unix = _SYSTEMD_UNIX_TS_RE.match(value)
    if unix:
        seconds = int(unix.group(1))
        if seconds <= 0:
            return None
        return datetime.fromtimestamp(seconds, tz=timezone.utc)

    human = _SYSTEMD_HUMAN_TS_RE.search(value)
    if not human:
        return None
    try:
        stamp = datetime.strptime(human.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None
    zone = (human.group(2) or "").upper()
    if zone in ("UTC", "GMT", "Z"):
        return stamp.replace(tzinfo=timezone.utc)
    # Any other abbreviation (CEST, …) is the host's own zone; systemd and the
    # watchdog run on that host, so reading it as local time is correct.
    return stamp.astimezone()


def _fmt_duration(seconds: float) -> str:
    """Compact human duration for alert text."""
    seconds = int(seconds)
    if seconds < 120:
        return f"{seconds}s"
    if seconds < 7200:
        return f"{seconds // 60}min"
    if seconds < 172800:
        return f"{seconds // 3600}h"
    return f"{seconds // 86400}d"


def _docker_running(name: str) -> bool:
    try:
        out = subprocess.run(
            ["docker", "inspect", "-f", "{{.State.Running}}", name],
            capture_output=True, text=True, timeout=5,
        )
        return out.stdout.strip() == "true"
    except Exception:
        return False


# Individual checks


def check_disk() -> tuple[str, str, str] | None:
    disk = shutil.disk_usage(get_data_disk_path())
    pct = round((disk.used / disk.total) * 100, 1)
    if pct >= 90:
        return (f"Disk usage {pct}% — critical, freeing space recommended.", "wd_disk_90", "critical")
    if pct >= 85:
        return (f"Disk usage {pct}% — over threshold.", "wd_disk_85", "warning")
    return None


def check_ram() -> tuple[str, str, str] | None:
    try:
        import psutil
    except ImportError:
        return None
    mem = psutil.virtual_memory()
    if mem.percent >= 92:
        return (
            f"RAM usage {mem.percent}% ({mem.used / 1024**3:.1f}/{mem.total / 1024**3:.1f} GB).",
            "wd_ram_92", "critical",
        )
    if mem.percent >= 85:
        return (f"RAM usage {mem.percent}%.", "wd_ram_85", "warning")
    return None


def check_siem_latency() -> tuple[str, str, str] | None:
    """Self-ping /health, alert if it lags."""
    global _SIEM_HEALTH_SKIP_WARNED
    if SIEM_HEALTH_URL is None:
        # No admin port configured (open-source default). Skip the probe rather
        # than request an empty URL, which would fire a critical page every hour.
        if not _SIEM_HEALTH_SKIP_WARNED:
            logger.warning(
                "SIEM health probe skipped: no probe URL configured "
                "(set WATCHDOG_HEALTH_URL or AISEC_SIEM_PORT to enable it)."
            )
            _SIEM_HEALTH_SKIP_WARNED = True
        return None
    try:
        start = time.perf_counter()
        with _urllib_req.urlopen(SIEM_HEALTH_URL, timeout=10) as r:
            r.read()
        elapsed_ms = (time.perf_counter() - start) * 1000
    except _urllib_err.URLError as e:
        return (f"SIEM /health unreachable: {e}", "wd_siem_down", "critical")
    except Exception as e:
        return (f"SIEM /health probe error: {e}", "wd_siem_probe", "warning")

    _LATENCY_HIST.append(elapsed_ms)
    if len(_LATENCY_HIST) > _LATENCY_HIST_MAX:
        _LATENCY_HIST.pop(0)

    # Need 3+ consecutive slow samples before alerting (hysteresis)
    if len(_LATENCY_HIST) >= 3 and all(x > SIEM_LATENCY_THRESHOLD_MS for x in _LATENCY_HIST[-3:]):
        avg = sum(_LATENCY_HIST[-3:]) / 3
        return (
            f"SIEM /health latency degraded: {avg:.0f} ms avg over last 3 probes (threshold {SIEM_LATENCY_THRESHOLD_MS} ms).",
            "wd_latency_high", "warning",
        )
    return None


WATCHDOG_LOOP_STALL_S = int(os.getenv("WATCHDOG_LOOP_STALL_S", "30"))


def check_event_loop_heartbeat() -> tuple[str, str, str] | None:
    """Detect event-loop starvation via the in-process heartbeat.

    The Cycle 5 HTTP wedge (sync I/O on the single uvicorn worker) slipped past
    check_siem_latency: a loop blocked on GIL-releasing I/O still answered
    /health intermittently, and the latency alert needs 3 consecutive slow
    probes (~3 min). The heartbeat is direct: the loop ticks a timestamp every
    few seconds; when it stops advancing the loop is starved. This watchdog
    runs in a separate thread of the same process, so it keeps observing the
    stale tick as long as the blocking call releases the GIL (all sync I/O,
    the exact Bug B/C/D class, does).
    """
    from defensestack import loop_heartbeat

    gap = loop_heartbeat.seconds_since_beat()
    if gap is None:
        return None  # heartbeat not started yet (early boot) or disabled
    if gap > WATCHDOG_LOOP_STALL_S:
        return (
            f"Event loop stalled: no heartbeat for {gap:.0f}s "
            f"(threshold {WATCHDOG_LOOP_STALL_S}s). The uvicorn worker is likely "
            f"blocked by synchronous I/O or a CPU-bound section on the loop.",
            "wd_loop_stall", "critical",
        )
    return None


def check_systemd_units() -> tuple[str, str, str] | None:
    """The two units whose death takes the lab offline, always critical."""
    for unit in _EXPLICIT_UNITS:
        state = _systemctl_state(unit)
        if state in ("inactive", "failed"):
            return (f"systemd unit `{unit}` is {state}.", f"wd_unit_{unit}", "critical")
    return None


def check_failed_project_units() -> tuple[str, str, str] | None:
    """Alert on any failed project unit, not just the two explicit ones.

    check_systemd_units only ever looked at defensestack.service and
    port-monitor.service, which left aisec-health-probe, aisec-webhook,
    aisec-netblock, aisec-log-centralizer and the timers outside the alert
    surface entirely: the health probe failed on every 30 s trigger, 2,880
    times a day, for days without paging anyone. One `systemctl --failed` call
    per loop covers every project unit, including ones added later.

    The two explicit units are skipped here so they keep their own severity and
    are never reported twice in the same tick. Each remaining unit gets its own
    dedupe key, and _next_to_report rotates between them so a permanently
    failed unit cannot hide a second one behind the hourly cooldown.
    """
    failed = [u for u in _failed_project_units() if u not in _EXPLICIT_UNITS]
    if not failed:
        return None
    by_key = {f"wd_failed_unit_{unit}": unit for unit in failed}
    key = _next_to_report(sorted(by_key))
    if key is None:
        return None
    unit = by_key[key]
    others = len(failed) - 1
    also = f" ({others} other project unit(s) also failed)" if others else ""
    return (f"systemd unit `{unit}` is failed.{also}", key, "warning")


def check_stale_timers() -> tuple[str, str, str] | None:
    """Alert on a project timer that stopped firing.

    A timer can stay `active` while its schedule no longer advances (masked
    dependency, clock jump, a service whose start job never returns). The unit
    state stays green, so only the last trigger time reveals it.
    """
    states = _unit_properties(list(_WATCHED_TIMERS), ["LoadState", "LastTriggerUSec"])
    if not states:
        return None  # systemctl unavailable: say nothing
    now = datetime.now(timezone.utc)
    stale: dict[str, str] = {}
    for unit, interval in _WATCHED_TIMERS.items():
        props = states.get(unit) or {}
        if props.get("LoadState") != "loaded":
            continue  # timer not installed on this host
        last = _parse_systemd_timestamp(props.get("LastTriggerUSec", ""))
        if last is None:
            continue  # never triggered yet (fresh boot) or unreadable value
        age = (now - last).total_seconds()
        limit = interval * _TIMER_STALE_FACTOR
        if age > limit:
            stale[f"wd_timer_stale_{unit}"] = (
                f"systemd timer `{unit}` last fired {_fmt_duration(age)} ago — "
                f"expected every {_fmt_duration(interval)}, stale past {_fmt_duration(limit)}."
            )
    key = _next_to_report(sorted(stale))
    if key is None:
        return None
    return (stale[key], key, "warning")


# deploy.sh stamps its own lines with `[$(date -Iseconds)]`. Fractional seconds
# are accepted too so a log written by another tool still parses.
_DEPLOY_TS_RE = re.compile(
    r"^\[(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:\d{2}|Z)?)]"
)


def _newest_deploy_timestamp(path: Path) -> datetime | None:
    """Newest `[ISO8601]` stamp in the tail of a deploy log, or None."""
    from defensestack.soc_analyzer import _iter_tail_lines

    newest: datetime | None = None
    for line in _iter_tail_lines(path, _DEPLOY_TAIL_BYTES):
        m = _DEPLOY_TS_RE.match(line)
        if not m:
            continue  # deploy.log interleaves raw journalctl output
        try:
            stamp = datetime.fromisoformat(m.group(1).replace("Z", "+00:00"))
        except ValueError:
            continue
        if stamp.tzinfo is None:
            stamp = stamp.astimezone()
        if newest is None or stamp > newest:
            newest = stamp
    return newest


def check_deploy_freshness() -> tuple[str, str, str] | None:
    """Alert when no deploy has landed for DEPLOY_STALE_DAYS.

    A webhook that silently stops accepting GitHub deliveries is invisible to
    every other check: the service stays up, /health stays green, and the box
    just keeps serving old code. deploy.log is several MB and this runs every
    minute, so only the tail is read, and only when the file has changed since
    the last parse.
    """
    global _DEPLOY_TAIL_FINGERPRINT, _DEPLOY_LAST_STAMP

    path = Path(DEPLOY_LOG_PATH)
    try:
        st = path.stat()
    except OSError:
        return None  # no deploy log here (dev machine), nothing to say

    fingerprint = (str(path), st.st_mtime, st.st_size)
    if fingerprint == _DEPLOY_TAIL_FINGERPRINT:
        newest = _DEPLOY_LAST_STAMP
    else:
        newest = _newest_deploy_timestamp(path)
        _DEPLOY_TAIL_FINGERPRINT = fingerprint
        _DEPLOY_LAST_STAMP = newest
    if newest is None:
        return None  # no parseable entry in the tail

    age_days = (datetime.now(timezone.utc) - newest).total_seconds() / 86400
    if age_days > DEPLOY_STALE_DAYS:
        return (
            f"No deploy recorded for {age_days:.1f} days (last entry in {path} at "
            f"{newest.isoformat(timespec='seconds')}, threshold {DEPLOY_STALE_DAYS}d). "
            f"Check the GitHub webhook and aisec-webhook.service.",
            "wd_deploy_stale", "warning",
        )
    return None


def check_docker_containers() -> tuple[str, str, str] | None:
    # Only check long-running production containers.
    # attacker is one-shot (restart: "no") and metasploitable is an optional lab target.
    expected = ("aisec-honeypot-wp", "aisec-logger")
    down = [name for name in expected if not _docker_running(name)]
    if down:
        return (f"Docker container(s) not running: {', '.join(down)}.", "wd_docker_down", "critical")
    return None


_OOM_RE = re.compile(r"\b(out of memory|oom-killer|killed process \d+)", re.IGNORECASE)


def check_oom_kills() -> tuple[str, str, str] | None:
    """Scan the last 5 min of dmesg for OOM events."""
    try:
        out = subprocess.run(
            ["dmesg", "-T", "--since", "5 minutes ago"],
            capture_output=True, text=True, timeout=8,
        )
        if out.returncode != 0:
            return None
    except Exception:
        return None
    matches = [line for line in out.stdout.splitlines() if _OOM_RE.search(line)]
    if matches:
        sample = matches[-1][:200]
        return (
            f"OOM-kill detected ({len(matches)} hit(s) in last 5 min). Last line: {sample}",
            "wd_oom", "critical",
        )
    return None


_LOCK_RE = re.compile(r"database is locked|sqlite3\.OperationalError", re.IGNORECASE)


def check_db_locks() -> tuple[str, str, str] | None:
    log_path = Path("logs/defensestack.log")
    if not log_path.exists():
        return None
    try:
        # Read only the tail (last 50 KB) to avoid scanning huge logs every min.
        size = log_path.stat().st_size
        offset = max(0, size - 50_000)
        with log_path.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            tail = fh.read()
    except Exception:
        return None
    cutoff = (datetime.now() - timedelta(minutes=5)).isoformat(sep=" ", timespec="seconds")
    recent_hits = 0
    for line in tail.splitlines():
        if _LOCK_RE.search(line) and (line[:19] >= cutoff or line[:19] == ""):
            recent_hits += 1
    if recent_hits >= 3:
        return (
            f"SQLite database lock errors: {recent_hits} hits in last 5 min — investigate WAL contention.",
            "wd_db_lock", "warning",
        )
    return None


def check_honeypot_scan_storm() -> tuple[str, str, str] | None:
    """Detect a sudden spike in unique attacker IPs.

    Compares the count of distinct src_ip in the last 5 min to the count over
    the prior 30 min. A 10× ratio (with absolute floor of 30 IPs/5min) qualifies.
    """
    hp = honeypot_log_path()
    if hp is None:
        return None

    now = datetime.now(timezone.utc)
    cutoff_recent = now - timedelta(minutes=5)
    cutoff_baseline = now - timedelta(minutes=35)
    recent_ips: set[str] = set()
    baseline_ips: set[str] = set()

    # Stream from the tail backward, but NDJSON is append-only and we need
    # ts comparison. Since spikes are recent, scanning the last ~5 MB is safe.
    try:
        size = hp.stat().st_size
        offset = max(0, size - 5_000_000)
        with hp.open("r", encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            # Discard the partial first line (offset can land mid-record)
            fh.readline()
            for line in fh:
                try:
                    rec = json.loads(line)
                except Exception:
                    continue
                ts = rec.get("ts", "")
                if not ts:
                    continue
                try:
                    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                except Exception:
                    continue
                if t.tzinfo is None:
                    t = t.replace(tzinfo=timezone.utc)
                ip = rec.get("src_ip", "")
                if not ip:
                    continue
                if t >= cutoff_recent:
                    recent_ips.add(ip)
                elif t >= cutoff_baseline:
                    baseline_ips.add(ip)
    except Exception:
        return None

    recent_n = len(recent_ips)
    baseline_n = max(1, len(baseline_ips) // 6)  # baseline normalized to 5-min equivalent
    if recent_n >= 30 and recent_n >= baseline_n * 10:
        return (
            f"Honeypot scan storm: {recent_n} unique IPs in last 5 min vs ~{baseline_n}/5min baseline.",
            "wd_scan_storm", "warning",
        )
    return None


def check_cti_quota() -> tuple[str, str, str] | None:
    try:
        from defensestack.cti_engine import get_cti_quota_status
        q = get_cti_quota_status()
    except Exception:
        return None
    abuse = q.get("abuseipdb") or {}
    shodan = q.get("shodan") or {}
    abuse_pct = (abuse.get("used_today") or 0) / max(1, abuse.get("daily_limit") or 1)
    shodan_month_pct = (shodan.get("used_month") or 0) / max(1, shodan.get("monthly_limit") or 1)
    if abuse_pct >= 0.9:
        return (
            f"AbuseIPDB quota at {int(abuse_pct * 100)}% — {abuse.get('used_today')}/{abuse.get('daily_limit')} today.",
            "wd_cti_abuse_90", "warning",
        )
    if shodan_month_pct >= 0.9:
        return (
            f"Shodan monthly quota at {int(shodan_month_pct * 100)}% — {shodan.get('used_month')}/{shodan.get('monthly_limit')}.",
            "wd_cti_shodan_90", "warning",
        )
    return None


def check_no_recent_sessions() -> tuple[str, str, str] | None:
    try:
        from defensestack.database import get_recent_session_count
        n = get_recent_session_count(hours=24)
    except Exception:
        return None
    if n == 0:
        return (
            "No agent R&D sessions recorded in the last 24h.",
            "wd_no_sessions_24h", "info",
        )
    return None


_ALL_CHECKS: list[Callable[[], tuple[str, str, str] | None]] = [
    check_disk,
    check_ram,
    check_siem_latency,
    check_event_loop_heartbeat,
    check_systemd_units,
    check_failed_project_units,
    check_stale_timers,
    check_deploy_freshness,
    check_docker_containers,
    check_oom_kills,
    check_db_locks,
    check_honeypot_scan_storm,
    check_cti_quota,
    check_no_recent_sessions,
]


def run_all_checks_once() -> list[tuple[str, str, str]]:
    """Execute every check, return the alerts that fired (post-cooldown)."""
    fired: list[tuple[str, str, str]] = []
    for chk in _ALL_CHECKS:
        result = _safe_run(chk)
        if not result:
            continue
        message, key, severity = result
        if send_alert(message, key=key, severity=severity):
            fired.append((message, key, severity))
    return fired


def _watchdog_loop() -> None:
    logger.info(f"Watchdog daemon starting (interval={WATCHDOG_INTERVAL}s)")
    # First run delayed: let the SIEM finish booting so /health responds.
    time.sleep(min(WATCHDOG_INTERVAL, 30))
    while True:
        try:
            run_all_checks_once()
        except Exception as e:
            logger.warning(f"Watchdog loop iteration failed: {e}")
        time.sleep(WATCHDOG_INTERVAL)


_WATCHDOG_THREAD: threading.Thread | None = None


def start_watchdog() -> None:
    """Spawn the watchdog daemon thread. Idempotent."""
    global _WATCHDOG_THREAD
    if _WATCHDOG_THREAD and _WATCHDOG_THREAD.is_alive():
        return
    if os.getenv("WATCHDOG_DISABLED", "").lower() in ("1", "true", "yes"):
        logger.info("Watchdog disabled by WATCHDOG_DISABLED env var")
        return
    _WATCHDOG_THREAD = threading.Thread(target=_watchdog_loop, daemon=True, name="watchdog-bg")
    _WATCHDOG_THREAD.start()
