"""Burst detection combining Kleinberg HMM + EWMA dynamic threshold."""
from __future__ import annotations


from defensestack.kleinberg import KleinbergBurstDetector


_KLEINBERG = KleinbergBurstDetector()

_EWMA_TRACKER: dict[str, dict] = {}
_EWMA_ALPHA = 0.3
_EWMA_MIN_THRESHOLD = 3


def _update_ewma(ip: str, rate: float) -> float:
    """Update EWMA for an IP and return dynamic threshold."""
    stats = _EWMA_TRACKER.setdefault(ip, {"mean": 0.0, "var": 0.0, "count": 0})
    stats["count"] += 1
    if stats["count"] == 1:
        stats["mean"] = rate
        stats["var"] = 0.0
    else:
        delta = rate - stats["mean"]
        stats["mean"] += _EWMA_ALPHA * delta
        stats["var"] = (1 - _EWMA_ALPHA) * stats["var"] + _EWMA_ALPHA * (delta ** 2)
    threshold = max(_EWMA_MIN_THRESHOLD, stats["mean"] + 3 * (stats["var"] ** 0.5))
    return threshold


def detect_burst(
    burst_tracker: dict[str, list[float]],
    client_ip: str,
    now: float,
    window_seconds: float = 60.0,
) -> tuple[bool, int, float, float]:
    """Update burst trackers and return (is_burst, kleinberg_state, rate, threshold)."""
    burst_tracker.setdefault(client_ip, []).append(now)
    burst_tracker[client_ip] = [t for t in burst_tracker[client_ip] if now - t < window_seconds]
    burst_count = len(burst_tracker[client_ip])

    kleinberg_state = _KLEINBERG.update(client_ip, now)
    rate = burst_count
    threshold = _update_ewma(client_ip, rate)
    is_burst = (kleinberg_state >= 1) and (rate >= threshold)
    return is_burst, kleinberg_state, rate, threshold


def prune_burst_trackers(burst_tracker: dict[str, list[float]], now: float, window_seconds: float = 60.0) -> None:
    """Remove stale entries from burst_tracker and Kleinberg."""
    for ip in list(burst_tracker.keys()):
        burst_tracker[ip] = [t for t in burst_tracker[ip] if now - t < window_seconds]
        if not burst_tracker[ip]:
            del burst_tracker[ip]
    _KLEINBERG.prune(now)


def reset_burst_state() -> None:
    """Clear all burst detection state (for tests)."""
    _KLEINBERG._state_costs.clear()
    _KLEINBERG._last_bucket.clear()
    _EWMA_TRACKER.clear()
