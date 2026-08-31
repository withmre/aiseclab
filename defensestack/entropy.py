"""Entropy calculations for temporal and payload analysis."""
import math
from collections import deque


class IATEntropyTracker:
    """Track Shannon entropy of inter-arrival times per IP."""

    def __init__(self, maxlen: int = 20):
        self._iat_by_ip: dict[str, deque[float]] = {}
        self._last_ts_by_ip: dict[str, float] = {}
        self._maxlen = maxlen

    def record(self, ip: str, ts: float) -> float:
        """Record a request at time *ts* and return the current IAT entropy.
        Returns 0.0 if not enough samples yet.
        """
        last = self._last_ts_by_ip.get(ip)
        self._last_ts_by_ip[ip] = ts
        if last is None:
            return 0.0

        iat = ts - last
        q = self._iat_by_ip.setdefault(ip, deque(maxlen=self._maxlen))
        q.append(iat)

        if len(q) < 3:
            return 0.0

        # Logarithmic bins: [0-10ms, 10-100ms, 100ms-1s, 1s-10s, 10s+]
        bins = [0, 0, 0, 0, 0]
        for val in q:
            if val < 0.01:
                bins[0] += 1
            elif val < 0.1:
                bins[1] += 1
            elif val < 1.0:
                bins[2] += 1
            elif val < 10.0:
                bins[3] += 1
            else:
                bins[4] += 1

        total = len(q)
        entropy = 0.0
        for count in bins:
            if count > 0:
                p = count / total
                entropy -= p * math.log2(p)
        return entropy

    def prune(self, ts: float, max_age: float = 300.0):
        """Remove stale IPs."""
        cutoff = ts - max_age
        stale = [ip for ip, last in self._last_ts_by_ip.items() if last < cutoff]
        for ip in stale:
            self._iat_by_ip.pop(ip, None)
            self._last_ts_by_ip.pop(ip, None)
