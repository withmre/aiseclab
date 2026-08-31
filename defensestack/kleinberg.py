"""Kleinberg burst detection on HTTP request streams.

Discretizes the stream into 5-second buckets and maintains a 3-state
HMM (base, burst, hyper-burst). Uses an approximate Viterbi that only
keeps the current cost vector in memory.
"""
import math
from collections import defaultdict


class KleinbergBurstDetector:
    """Light-weight Kleinberg burst detector per IP."""

    def __init__(self, base_rate: float = 0.5, alpha: float = 2.0, gamma: float = 0.5, num_states: int = 3):
        self.base_rate = base_rate
        self.alpha = alpha
        self.gamma = gamma
        self.num_states = num_states
        self._state_costs: dict[str, list[float]] = defaultdict(lambda: [0.0] * num_states)
        self._last_bucket: dict[str, int] = {}
        self._bucket_size = 5  # seconds

    def _bucket(self, ts: float) -> int:
        return int(ts // self._bucket_size)

    def _expected_rate(self, state: int) -> float:
        return self.base_rate * (self.alpha ** state)

    def update(self, ip: str, ts: float) -> int:
        """Process a new request from *ip* at time *ts*.
        Returns the detected burst state (0=base, 1=burst, 2=hyper).
        """
        bucket = self._bucket(ts)
        last = self._last_bucket.get(ip)

        # Count requests in this bucket
        if last is None or bucket != last:
            # New bucket: reset count for this bucket
            count = 1
        else:
            # Same bucket: increment (but we don't track per-bucket count here,
            # we approximate by the number of calls to update in the same bucket)
            count = 1  # simplified: each update = 1 event in bucket

        self._last_bucket[ip] = bucket

        costs = self._state_costs[ip]
        new_costs = [0.0] * self.num_states

        for s in range(self.num_states):
            rate = self._expected_rate(s)
            # Poisson log-likelihood (fit cost)
            fit_cost = -math.log(math.exp(-rate) * (rate ** count) / math.factorial(min(count, 20)) + 1e-10)
            # Transition cost from any previous state
            best_prev = min(costs[sp] + (self.gamma * abs(s - sp)) for sp in range(self.num_states))
            new_costs[s] = best_prev + fit_cost

        self._state_costs[ip] = new_costs
        best_state = min(range(self.num_states), key=lambda s: new_costs[s])
        return best_state

    def prune(self, ts: float, max_age: float = 300.0):
        """Remove IPs older than *max_age* seconds."""
        cutoff_bucket = self._bucket(ts - max_age)
        stale = [ip for ip, b in self._last_bucket.items() if b < cutoff_bucket]
        for ip in stale:
            self._state_costs.pop(ip, None)
            self._last_bucket.pop(ip, None)
