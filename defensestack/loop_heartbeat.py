"""Event-loop liveness heartbeat.

The SIEM runs a single uvicorn worker, so any blocking call made directly on
the event loop (sync sqlite, urllib, subprocess, or a CPU-bound section)
starves every concurrent request, the Cycle 5 HTTP wedge. The in-process
`/health` self-probe in the watchdog missed it because a loop blocked on
GIL-releasing I/O can still answer `/health` intermittently, and the latency
alert needs three consecutive slow probes (~3 min).

This module is the detection primitive: an async task on the loop calls
`beat()` every few seconds. When the loop is starved the timestamp stops
advancing. The watchdog runs in a separate daemon thread of the SAME process,
so as long as the blocking call releases the GIL (all sync I/O does, the exact
Bug B/C/D class), the watchdog thread keeps running and observes the stale
heartbeat. A pure CPU-bound section that never releases the GIL would also
starve the watchdog thread; catching that needs an out-of-process probe.

Monotonic time is used for the staleness delta: writer (loop thread) and reader
(watchdog thread) share one process clock, so it is immune to NTP wall-clock
jumps. `last_beat_wall()` is exposed for out-of-process readers (e.g. a systemd
timer) that cannot share the monotonic clock.
"""
from __future__ import annotations

import time

_last_beat_monotonic: float | None = None
_last_beat_wall: float | None = None


def beat() -> None:
    """Record a heartbeat tick. Called from the event loop."""
    global _last_beat_monotonic, _last_beat_wall
    _last_beat_monotonic = time.monotonic()
    _last_beat_wall = time.time()


def seconds_since_beat() -> float | None:
    """Seconds since the last tick, or None if the heartbeat never started."""
    if _last_beat_monotonic is None:
        return None
    return time.monotonic() - _last_beat_monotonic


def last_beat_wall() -> float | None:
    """Wall-clock time of the last tick (for out-of-process readers)."""
    return _last_beat_wall


def reset() -> None:
    """Clear heartbeat state (test helper)."""
    global _last_beat_monotonic, _last_beat_wall
    _last_beat_monotonic = None
    _last_beat_wall = None
