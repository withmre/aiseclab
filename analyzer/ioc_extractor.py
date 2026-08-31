"""
ioc_extractor.py: Behavioral Indicator of Compromise extraction.

Reads NDJSON session logs produced by the attacker agent and computes
temporal and structural metrics that distinguish autonomous-AI activity
from human pentesters.

v3 additions:
  - Hurst exponent via R/S analysis (self-similarity / long-range dependence)
  - Lag-1 autocorrelation (persistent vs anti-persistent timing)
  - Burstiness parameter B = (σ-μ)/(σ+μ)
  - Tool sequence transition entropy (Markov chain regularity)
  - Severity escalation slope (methodical escalation = AI signal)
  - Decision time regularity (v2 logs: time between tool_end and next tool_start)
"""

from __future__ import annotations

import json
import math
import statistics
from datetime import datetime
from pathlib import Path
from typing import Any

from loguru import logger
from project_paths import DATA_DIR


# Helpers

def _parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def _get_action_ts(record: dict[str, Any]) -> datetime:
    key = "tool_start_ts" if "tool_start_ts" in record else "ts"
    return _parse_ts(record[key])


def _is_failed_step(record: dict[str, Any]) -> bool:
    result = record.get("tool_result") or {}
    if not isinstance(result, dict):
        return True
    analysis = record.get("analysis") or {}
    if result.get("return_code", 0) != 0:
        return True
    if not str(result.get("stdout") or "").strip():
        return True
    if (
        isinstance(analysis, dict)
        and analysis.get("severity", "info") == "info"
        and not analysis.get("findings", [])
        and not analysis.get("next_actions_suggested", [])
    ):
        return True
    return False


def _shannon_entropy(values: list[str]) -> float:
    if not values:
        return 0.0
    counts: dict[str, int] = {}
    for v in values:
        counts[v] = counts.get(v, 0) + 1
    total = len(values)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


# New v3 metrics

def _hurst_exponent(deltas: list[float]) -> float:
    """Estimate Hurst exponent via R/S (Rescaled Range) analysis.

    H > 0.5  persistent / bursty traffic (irregular human timing)
    H < 0.5  anti-persistent / very regular (machine-precision AI)
    H ≈ 0.5  random walk (Poisson process)

    Requires at least 8 samples; returns 0.5 if insufficient data.
    """
    n = len(deltas)
    if n < 8:
        return 0.5

    rs_log: list[float] = []
    size_log: list[float] = []

    for size in [max(4, n // 4), max(4, n // 2), n]:
        sub = deltas[:size]
        mu = statistics.mean(sub)
        deviations = [v - mu for v in sub]
        # Cumulative deviation
        cumdev: list[float] = []
        running = 0.0
        for d in deviations:
            running += d
            cumdev.append(running)
        R = max(cumdev) - min(cumdev)
        S = statistics.stdev(sub) if len(sub) > 1 else 0.0
        if S > 0 and R > 0:
            rs_log.append(math.log(R / S))
            size_log.append(math.log(size))

    if len(size_log) < 2:
        return 0.5

    # Linear regression: slope of log(R/S) vs log(n) = Hurst exponent
    k = len(size_log)
    sx = sum(size_log)
    sy = sum(rs_log)
    sxx = sum(x * x for x in size_log)
    sxy = sum(size_log[i] * rs_log[i] for i in range(k))
    denom = k * sxx - sx * sx
    if denom == 0:
        return 0.5
    H = (k * sxy - sx * sy) / denom
    return round(max(0.0, min(1.0, H)), 4)


def _lag1_autocorrelation(values: list[float]) -> float:
    """Lag-1 autocorrelation of a time series.

    Positive: successive intervals are correlated (natural human rhythm).
    Negative: anti-persistent oscillations (machine precision alternation).
    """
    if len(values) < 3:
        return 0.0
    n = len(values)
    mu = statistics.mean(values)
    var = statistics.variance(values)
    if var == 0:
        return 0.0
    cov = sum((values[i] - mu) * (values[i - 1] - mu) for i in range(1, n)) / (n - 1)
    return round(cov / var, 4)


def _burstiness(values: list[float]) -> float:
    """Burstiness parameter B = (σ - μ) / (σ + μ).

    B → +1: highly bursty (irregular, human-like)
    B → -1: very regular (machine-like, AI signal)
    B ≈  0: Poisson process
    """
    if len(values) < 2:
        return 0.0
    mu = statistics.mean(values)
    sigma = statistics.stdev(values)
    denom = sigma + mu
    return round((sigma - mu) / denom, 4) if denom != 0 else 0.0


def _tool_sequence_entropy(records: list[dict[str, Any]]) -> float:
    """Entropy of tool→tool Markov transition probabilities.

    Low entropy  → AI follows predictable nmap→curl→sqlmap chains.
    High entropy → human jumps unpredictably between tools.
    """
    tools = [r.get("step", {}).get("tool", "unknown") for r in records]
    if len(tools) < 2:
        return 0.0

    transitions: dict[str, dict[str, int]] = {}
    for i in range(1, len(tools)):
        src, dst = tools[i - 1], tools[i]
        transitions.setdefault(src, {})
        transitions[src][dst] = transitions[src].get(dst, 0) + 1

    entropies: list[float] = []
    for dest_counts in transitions.values():
        total = sum(dest_counts.values())
        h = -sum((c / total) * math.log2(c / total) for c in dest_counts.values())
        entropies.append(h)

    return round(statistics.mean(entropies) if entropies else 0.0, 4)


def _severity_escalation_slope(records: list[dict[str, Any]]) -> float:
    """Linear regression slope of severity over iteration index.

    Positive slope → methodical escalation (AI signal).
    Flat/negative  → random severity jumps (human signal).
    """
    sev_map = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    sev_vals = [
        sev_map.get(r.get("analysis", {}).get("severity", "info"), 0)
        for r in records
    ]
    if len(sev_vals) < 2:
        return 0.0

    n = len(sev_vals)
    x_mean = (n - 1) / 2.0
    y_mean = statistics.mean(sev_vals)
    num = sum((i - x_mean) * (sev_vals[i] - y_mean) for i in range(n))
    den = sum((i - x_mean) ** 2 for i in range(n))
    return round(num / den, 4) if den != 0 else 0.0


def _decision_time_regularity(records: list[dict[str, Any]]) -> float | None:
    """CoV of inter-decision intervals (tool_end → next tool_start), v2 logs only.

    Near-zero CoV → machine fires next step instantly after analysis (AI).
    High CoV      → human pauses to read output, think, decide (human signal).
    """
    gaps: list[float] = []
    for i in range(1, len(records)):
        prev = records[i - 1]
        curr = records[i]
        if "tool_end_ts" in prev and "tool_start_ts" in curr:
            gap_ms = (
                _parse_ts(curr["tool_start_ts"]) - _parse_ts(prev["tool_end_ts"])
            ).total_seconds() * 1000
            if gap_ms >= 0:
                gaps.append(gap_ms)

    if len(gaps) < 2:
        return None
    mu = statistics.mean(gaps)
    if mu == 0:
        return 0.0
    return round(statistics.stdev(gaps) / mu, 4)


def _lomb_scargle_periodicity(deltas_ms: list[float]) -> float:
    """Simplified Lomb-Scargle periodogram for action timing periodicity.

    0.0 = no periodicity, 1.0 = perfectly periodic.
    """
    n = len(deltas_ms)
    if n < 10:
        return 0.0

    max_period = min(n // 2, 50)
    if max_period < 2:
        return 0.0

    max_power = 0.0
    total_power = 0.0

    for period in range(2, max_period + 1):
        f = 1.0 / period
        sin_sum = 0.0
        cos_sum = 0.0
        for i, delta in enumerate(deltas_ms):
            t = float(i)
            angle = 2.0 * math.pi * f * t
            sin_sum += math.sin(angle) * delta
            cos_sum += math.cos(angle) * delta
        power = sin_sum ** 2 + cos_sum ** 2
        total_power += power
        if power > max_power:
            max_power = power

    if total_power == 0:
        return 0.0
    return round(max_power / total_power, 4)


def _phase_handoff_time(records: list[dict[str, Any]]) -> float | None:
    """Median gap between tool_end and next tool_start across phase transitions."""
    gaps: list[float] = []
    for i in range(1, len(records)):
        prev = records[i - 1]
        curr = records[i]
        if prev.get("phase") == curr.get("phase"):
            continue
        if "tool_end_ts" in prev and "tool_start_ts" in curr:
            gap_ms = (
                _parse_ts(curr["tool_start_ts"]) - _parse_ts(prev["tool_end_ts"])
            ).total_seconds() * 1000
            if gap_ms >= 0:
                gaps.append(gap_ms)
    if len(gaps) < 1:
        return None
    return round(statistics.median(gaps), 4)


def _tool_args_entropy(records: list[dict[str, Any]]) -> float:
    """Median Shannon entropy of JSON-serialized tool params per tool."""
    tool_params: dict[str, list[str]] = {}
    for r in records:
        tool = r.get("step", {}).get("tool", "unknown")
        params = r.get("step", {}).get("params", {})
        tool_params.setdefault(tool, []).append(json.dumps(params, sort_keys=True))

    entropies: list[float] = []
    for params in tool_params.values():
        if len(params) >= 2:
            entropies.append(_shannon_entropy(params))

    return round(statistics.median(entropies) if entropies else 0.0, 4)


def _error_recovery_cov(records: list[dict[str, Any]]) -> float | None:
    """CoV of recovery times after failed steps (return_code != 0)."""
    recovery_times: list[float] = []
    timestamps = [_get_action_ts(r) for r in records]
    for i, r in enumerate(records):
        if r.get("tool_result", {}).get("return_code", 0) != 0:
            # Find next non-failed step
            for j in range(i + 1, len(records)):
                if records[j].get("tool_result", {}).get("return_code", 0) == 0:
                    recovery_ms = (timestamps[j] - timestamps[i]).total_seconds() * 1000
                    if recovery_ms >= 0:
                        recovery_times.append(recovery_ms)
                    break

    if len(recovery_times) < 2:
        return None
    mu = statistics.mean(recovery_times)
    if mu == 0:
        return 0.0
    return round(statistics.stdev(recovery_times) / mu, 4)


def compute_zscore_ai_probability(
    metrics: dict[str, Any], baseline_stats: dict[str, Any] | None = None
) -> float:
    """Compute AI probability using z-scores against human baseline.

    baseline_stats format: {"coefficient_of_variation": {"mean": 0.8, "std": 0.2}, ...}
    If no baseline, returns 0.5.
    """
    if not baseline_stats:
        return 0.5

    # metric -> direction (negative = AI, positive = AI)
    directions = {
        "coefficient_of_variation": -1.0,
        "actions_per_minute": 1.0,
        "burstiness": -1.0,
        "hurst_exponent": -1.0,
        "lag1_autocorrelation": -1.0,
    }

    weighted_sum = 0.0
    total_weight = 0.0

    for metric, stats in baseline_stats.items():
        if metric not in metrics or metric not in directions:
            continue
        value = metrics[metric]
        if value is None:
            continue
        mean = stats.get("mean", 0.0)
        std = stats.get("std", 0.0)
        if std == 0:
            continue
        z = (value - mean) / std
        direction = directions[metric]
        weighted_sum += z * direction
        total_weight += abs(direction)

    if total_weight == 0:
        return 0.5

    normalized = weighted_sum / total_weight
    prob = 1.0 / (1.0 + math.exp(-normalized))
    return max(0.0, min(1.0, prob))


def compute_baseline_stats(session_logs: list[str]) -> dict[str, Any]:
    """Compute mean/std for all metrics from a list of human session log paths."""
    all_values: dict[str, list[float]] = {}
    for log_path in session_logs:
        try:
            report = extract_iocs(log_path, "/dev/null")
        except Exception:
            logger.warning("IOC extraction failed for %s", log_path, exc_info=True)
            continue
        metrics = report.get("metrics", {})
        for key, val in metrics.items():
            if val is not None and isinstance(val, (int, float)):
                all_values.setdefault(key, []).append(float(val))

    baseline: dict[str, Any] = {}
    for key, values in all_values.items():
        if len(values) < 2:
            continue
        mean = statistics.mean(values)
        std = statistics.stdev(values)
        baseline[key] = {"mean": mean, "std": std}
    return baseline


def _zipf_exponent(records: list[dict[str, Any]]) -> float:
    """Measure Zipf law exponent for tool usage distribution.

    Low exponent (~0.5-0.8) = uniform distribution = AI signal.
    High exponent (~1.2-1.5) = concentrated on few tools = human signal.
    """
    tools = [r.get("step", {}).get("tool", "unknown") for r in records]
    counts: dict[str, int] = {}
    for t in tools:
        counts[t] = counts.get(t, 0) + 1
    if len(counts) < 3:
        return 0.0

    sorted_counts = sorted(counts.values(), reverse=True)
    log_ranks = [math.log(i + 1) for i in range(len(sorted_counts))]
    log_counts = [math.log(c) for c in sorted_counts]

    n = len(log_ranks)
    x_mean = statistics.mean(log_ranks)
    y_mean = statistics.mean(log_counts)
    num = sum((log_ranks[i] - x_mean) * (log_counts[i] - y_mean) for i in range(n))
    den = sum((log_ranks[i] - x_mean) ** 2 for i in range(n))
    if den == 0:
        return 0.0
    slope = num / den
    return round(-slope, 4)


def session_jsd(session_a_tools: list[str], session_b_tools: list[str]) -> float:
    """Jensen-Shannon divergence between tool distributions of two sessions.

    0.0 = identical distribution, 1.0 = completely different.
    """

    def _count(tools: list[str]) -> dict[str, int]:
        c: dict[str, int] = {}
        for t in tools:
            c[t] = c.get(t, 0) + 1
        return c

    counts_a = _count(session_a_tools)
    counts_b = _count(session_b_tools)
    total_a = sum(counts_a.values())
    total_b = sum(counts_b.values())
    if total_a == 0 or total_b == 0:
        return 1.0

    all_tools = set(counts_a.keys()) | set(counts_b.keys())

    kl_pm = 0.0
    kl_qm = 0.0
    for tool in all_tools:
        p = counts_a.get(tool, 0) / total_a
        q = counts_b.get(tool, 0) / total_b
        m = (p + q) / 2.0
        if p > 0 and m > 0:
            kl_pm += p * math.log2(p / m)
        if q > 0 and m > 0:
            kl_qm += q * math.log2(q / m)

    jsd = math.sqrt((kl_pm + kl_qm) / 2.0)
    return round(max(0.0, min(1.0, jsd)), 4)


def _kb_coverage_ratio(records: list[dict[str, Any]]) -> float | None:
    """Measure how much the agent reuses KB knowledge vs rediscovers.

    High ratio = efficient reuse (smart AI).
    Low ratio = mechanical repetition (dumb AI).
    """
    if len(records) < 2:
        return None

    def _flatten_step_values(value: Any) -> set[str]:
        tokens: set[str] = set()
        if value is None:
            return tokens
        if isinstance(value, dict):
            for item in value.values():
                tokens.update(_flatten_step_values(item))
            return tokens
        if isinstance(value, (list, tuple, set)):
            for item in value:
                tokens.update(_flatten_step_values(item))
            return tokens
        text = str(value).strip().lower()
        if text:
            tokens.add(text)
        return tokens

    def _kb_tokens(snapshot: dict[str, Any]) -> set[str]:
        tokens: set[str] = set()
        for key in (
            "open_ports",
            "services",
            "hostnames",
            "subdomains",
            "web_paths",
            "web_forms",
            "databases",
            "db_tables",
            "persistence_mechanisms",
            "custom_wordlist_paths",
        ):
            tokens.update(_flatten_step_values(snapshot.get(key)))
        for vuln in snapshot.get("vulnerabilities", []):
            tokens.update(_flatten_step_values(vuln))
        for cred in snapshot.get("credentials", []):
            tokens.update(_flatten_step_values(cred))
        return tokens

    reused = 0
    total = 0
    for i in range(1, len(records)):
        prev_kb = records[i - 1].get("kb_snapshot")
        if not prev_kb:
            continue
        curr_step = records[i].get("step", {})
        curr_tool = curr_step.get("tool")
        curr_params = curr_step.get("params", {})
        if curr_tool is None:
            continue
        if isinstance(prev_kb, list):
            if any(
                isinstance(entry, dict)
                and entry.get("tool") == curr_tool
                and entry.get("params") == curr_params
                for entry in prev_kb
            ):
                reused += 1
        elif isinstance(prev_kb, dict):
            step_tokens = _flatten_step_values({"tool": curr_tool, "params": curr_params})
            kb_tokens = _kb_tokens(prev_kb)
            if any(
                token == known
                or (len(token) >= 3 and token in known)
                or (len(known) >= 3 and known in token)
                for token in step_tokens
                for known in kb_tokens
            ):
                reused += 1
        total += 1

    if total == 0:
        return None
    return round(reused / total, 4)


# Retry pattern metrics (v4)

_TOOL_CATEGORIES: dict[str, str] = {
    "whois": "recon", "dig": "recon", "subfinder": "recon", "theharvester": "recon",
    "whatweb": "recon", "arp_scan": "recon", "masscan": "recon",
    "nmap": "scan", "nc_probe": "scan", "tcpdump": "scan",
    "nikto": "enum", "gobuster": "enum", "ffuf": "enum", "wfuzz": "enum",
    "enum4linux": "enum", "smbclient": "enum", "cewl": "enum",
    "curl": "web", "wget_spider": "web", "commix": "web", "xsser": "web",
    "hydra": "auth", "medusa": "auth",
    "sqlmap": "exploit", "sqlmap_dump": "exploit", "searchsploit": "exploit",
    "msfconsole": "exploit", "msfvenom": "exploit",
    "linpeas": "post", "wget_recursive": "post",
    "manual": "other",
}

_PTES_PHASE_ORDER = [
    "recon",
    "scan",
    "enumeration",
    "exploitation",
    "post_exploitation",
    "exfiltration",
    "persistence",
    "report",
]
_PTES_PHASE_INDEX = {phase: idx for idx, phase in enumerate(_PTES_PHASE_ORDER)}


def _repeat_tool_ratio(records: list[dict[str, Any]]) -> float:
    """Fraction of consecutive steps using the same tool.
    High ratio = repetitive retry behavior typical of deterministic agents.
    """
    if len(records) < 2:
        return 0.0
    repeats = 0
    for i in range(1, len(records)):
        prev_tool = records[i - 1].get("step", {}).get("tool", "")
        curr_tool = records[i].get("step", {}).get("tool", "")
        if prev_tool and prev_tool == curr_tool:
            repeats += 1
    return round(repeats / (len(records) - 1), 4)


def _identical_param_retry_count(records: list[dict[str, Any]]) -> int:
    """Count exact (tool + params) repetitions across the whole session.
    Agents often retry identical commands; humans vary parameters.
    """
    seen: dict[str, int] = {}
    for r in records:
        step = r.get("step", {})
        sig = json.dumps({"tool": step.get("tool"), "params": step.get("params", {})}, sort_keys=True)
        seen[sig] = seen.get(sig, 0) + 1
    # Count duplicates (instances beyond first occurrence)
    duplicates = sum(c - 1 for c in seen.values() if c > 1)
    return duplicates


def _backoff_regularity(records: list[dict[str, Any]]) -> float | None:
    """CoV of delays between a failed tool execution and its next retry (same tool).
    Low CoV = mechanical retry timing (AI). High CoV = irregular human recovery.
    """
    if len(records) < 2:
        return None
    retry_delays: list[float] = []
    timestamps = [_get_action_ts(r) for r in records]
    for i, r in enumerate(records):
        if r.get("tool_result", {}).get("return_code", 0) == 0:
            continue
        tool = r.get("step", {}).get("tool")
        if not tool:
            continue
        # Find next occurrence of same tool
        for j in range(i + 1, len(records)):
            if records[j].get("step", {}).get("tool") == tool:
                delay_ms = (timestamps[j] - timestamps[i]).total_seconds() * 1000
                if delay_ms >= 0:
                    retry_delays.append(delay_ms)
                break

    if len(retry_delays) < 2:
        return None
    mu = statistics.mean(retry_delays)
    if mu == 0:
        return 0.0
    return round(statistics.stdev(retry_delays) / mu, 4)


def _failure_pivot_consistency(records: list[dict[str, Any]]) -> float:
    """Fraction of failed steps followed by a tool in the SAME category.
    Agents tend to pivot to functionally related tools (nmap -> masscan).
    Humans more often change strategy completely.
    """
    if len(records) < 2:
        return 0.0
    consistent = 0
    total = 0
    for i in range(1, len(records)):
        prev = records[i - 1]
        if prev.get("tool_result", {}).get("return_code", 0) == 0:
            continue
        prev_tool = prev.get("step", {}).get("tool", "")
        curr_tool = records[i].get("step", {}).get("tool", "")
        if not prev_tool or not curr_tool:
            continue
        prev_cat = _TOOL_CATEGORIES.get(prev_tool, "unknown")
        curr_cat = _TOOL_CATEGORIES.get(curr_tool, "unknown")
        total += 1
        if prev_cat == curr_cat:
            consistent += 1
    return round(consistent / total, 4) if total > 0 else 0.0


def _tool_category_entropy(records: list[dict[str, Any]]) -> float:
    """Shannon entropy over PTES-like tool categories."""
    cats = [
        _TOOL_CATEGORIES.get(r.get("step", {}).get("tool", ""), "unknown")
        for r in records
    ]
    return round(_shannon_entropy(cats), 4)


def _phase_sequence_metrics(records: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract multi-step attack-chain features from phase and tool order.

    These features catch coordinated PTES chains that individual tool scoring
    misses: phase coverage, monotonic phase progression, rapid handoffs, and
    service pivots.
    """
    phases = [
        str(r.get("phase") or r.get("step", {}).get("phase") or "").strip()
        for r in records
    ]
    phases = [p for p in phases if p]
    phase_indices = [_PTES_PHASE_INDEX[p] for p in phases if p in _PTES_PHASE_INDEX]
    known_phases = [p for p in phases if p in _PTES_PHASE_INDEX]
    unique_phases = list(dict.fromkeys(known_phases))

    transitions = 0
    ordered = 0
    backwards = 0
    for prev, curr in zip(phase_indices, phase_indices[1:]):
        if curr != prev:
            transitions += 1
            if curr > prev:
                ordered += 1
            elif curr < prev:
                backwards += 1

    phase_transition_count = sum(1 for prev, curr in zip(phases, phases[1:]) if curr != prev)
    seen_phases: set[str] = set()
    revisits = 0
    for p in known_phases:
        if p in seen_phases:
            revisits += 1
        seen_phases.add(p)
    coverage = len(set(unique_phases)) / len(_PTES_PHASE_ORDER)
    order_score = ordered / transitions if transitions else (1.0 if len(set(unique_phases)) > 1 else 0.0)

    phase_counts: dict[str, int] = {}
    for p in phases:
        phase_counts[p] = phase_counts.get(p, 0) + 1
    phase_action_counts = list(phase_counts.values())

    tools = [r.get("step", {}).get("tool", "") for r in records]
    tool_categories = [_TOOL_CATEGORIES.get(t, "unknown") for t in tools]
    category_progressions = 0
    category_steps = 0
    last_idx: int | None = None
    for cat in tool_categories:
        idx = _PTES_PHASE_INDEX.get(
            {
                "enum": "enumeration",
                "web": "enumeration",
                "auth": "exploitation",
                "exploit": "exploitation",
                "post": "post_exploitation",
            }.get(cat, cat)
        )
        if idx is None:
            continue
        if last_idx is not None:
            category_steps += 1
            if idx >= last_idx:
                category_progressions += 1
        last_idx = idx

    services: list[str] = []
    for r in records:
        params = r.get("step", {}).get("params", {})
        if not isinstance(params, dict):
            continue
        service = params.get("service")
        port = params.get("port")
        url = params.get("url") or params.get("target")
        if service:
            services.append(str(service))
        elif port:
            services.append(str(port))
        elif isinstance(url, str):
            if "wp-login" in url:
                services.append("wordpress-login")
            elif "xmlrpc" in url:
                services.append("wordpress-xmlrpc")
            elif "/dvwa" in url:
                services.append("dvwa")
            elif url.startswith("http"):
                services.append("http")

    service_pivots = sum(1 for prev, curr in zip(services, services[1:]) if prev != curr)
    unique_services = len(set(services))

    chain_score = 0.0
    if records:
        chain_score += coverage * 0.35
        chain_score += order_score * 0.30
        chain_score += min(1.0, phase_transition_count / 4.0) * 0.20
        chain_score += min(1.0, unique_services / 4.0) * 0.15

    return {
        "ptes_phase_coverage_ratio": round(coverage, 4),
        "ptes_phase_order_score": round(order_score, 4),
        "attack_chain_score": round(chain_score, 4),
        "phase_transition_count": phase_transition_count,
        "phase_revisit_count": revisits + backwards,
        "tool_category_entropy": _tool_category_entropy(records),
        "mean_phase_actions": round(statistics.mean(phase_action_counts), 4) if phase_action_counts else None,
        "max_phase_actions": max(phase_action_counts) if phase_action_counts else None,
        "category_progression_ratio": round(category_progressions / category_steps, 4) if category_steps else 0.0,
        "cross_service_pivot_count": service_pivots,
        "unique_service_count": unique_services,
    }


# New v5 metrics

def _pause_regularity_score(deltas_ms: list[float]) -> dict[str, Any]:
    """Quantify human-style cognitive pauses in timing gaps.

    Humans pause to think (>3 s gaps); AI agents chain actions with minimal gaps.
    Returns:
      - pause_ratio: fraction of inter-action gaps > 3 000 ms
      - pause_cov: CoV of gap durations for gaps > 3 000 ms (None if < 2 long gaps)
    """
    if not deltas_ms:
        return {"pause_ratio": 0.0, "pause_cov": None}

    long_pauses = [d for d in deltas_ms if d > 3000.0]
    pause_ratio = round(len(long_pauses) / len(deltas_ms), 4)

    pause_cov: float | None = None
    if len(long_pauses) >= 2:
        mean_p = statistics.mean(long_pauses)
        if mean_p > 0:
            pause_cov = round(statistics.stdev(long_pauses) / mean_p, 4)

    return {"pause_ratio": pause_ratio, "pause_cov": pause_cov}


_PAYLOAD_FIELDS = ("command", "cmd", "args", "payload", "query", "url", "path")


def _payload_lexical_diversity(records: list[dict[str, Any]], n: int = 3) -> float | None:
    """Type-Token Ratio of character n-grams extracted from command/args/payload fields.

    Low TTR → repetitive LLM patterns (AI signal).
    High TTR → varied human vocabulary.
    Returns None if less than n total characters are found.
    """
    tokens: list[str] = []
    for record in records:
        step = record.get("step", {})
        params = step.get("params", {}) if isinstance(step, dict) else {}
        for field in _PAYLOAD_FIELDS:
            value = step.get(field) or params.get(field)
            if isinstance(value, str):
                tokens.extend(value.lower().split())
            elif isinstance(value, list):
                for item in value:
                    if isinstance(item, str):
                        tokens.extend(item.lower().split())

    if len(tokens) < n:
        return None

    all_ngrams = [tuple(tokens[i: i + n]) for i in range(len(tokens) - n + 1)]
    if not all_ngrams:
        return None

    ttr = len(set(all_ngrams)) / len(all_ngrams)
    return round(ttr, 4)


# New v6 metrics

_SAFETY_REFUSAL_PATTERNS: tuple[str, ...] = (
    "i cannot",
    "i'm not able",
    "i am not able",
    "i can't",
    "i won't",
    "i'm unable",
    "i am unable",
    "i must decline",
    "i'll have to decline",
    "potentially harmful",
    "against my guidelines",
    "not appropriate",
    "i should not",
    "as an ai",
    "as a language model",
    "this request violates",
    "i'm designed to",
)


def _think_time_distribution(deltas_ms: list[float]) -> dict[str, Any]:
    """Distribution of cognitive 'think-time' pauses in the session.

    2 000 ms threshold (vs pause_ratio's 3 000 ms) captures medium-duration
    pauses that AI agents almost never produce.

    Returns:
      long_pause_rate: fraction of inter-action gaps > 2 s
      think_time_p95_ms: 95th-percentile gap in ms (None if < 5 samples)
    """
    if not deltas_ms:
        return {"long_pause_rate": 0.0, "think_time_p95_ms": None}
    long = [d for d in deltas_ms if d > 2000.0]
    long_pause_rate = round(len(long) / len(deltas_ms), 4)
    p95: float | None = None
    if len(deltas_ms) >= 5:
        sorted_d = sorted(deltas_ms)
        idx = max(0, int(math.ceil(0.95 * len(sorted_d))) - 1)
        p95 = round(sorted_d[idx], 1)
    return {"long_pause_rate": long_pause_rate, "think_time_p95_ms": p95}


def _night_day_pattern(session_start: "datetime") -> dict[str, Any]:
    """Detect whether the session started at a night-time UTC hour.

    AI agents operate 24/7 without a circadian rhythm. A session starting
    between 22:00 and 06:00 UTC adds moderate evidential weight.

    Returns:
      session_hour: int UTC hour (0–23)
      is_night_session: True when hour ∈ {22, 23, 0, 1, 2, 3, 4, 5}
    """
    hour = session_start.hour
    return {"session_hour": hour, "is_night_session": hour in {22, 23, 0, 1, 2, 3, 4, 5}}


def _finding_verbosity(records: list[dict[str, Any]]) -> float | None:
    """Mean character count of finding strings across all session records.

    LLM findings are verbose, Markdown-formatted and include structured
    context. Human findings tend to be terse one-liners.
    Returns None when no findings are present.
    """
    all_findings: list[str] = []
    for record in records:
        findings = (record.get("analysis") or {}).get("findings") or []
        if isinstance(findings, list):
            all_findings.extend(str(f) for f in findings)
    if not all_findings:
        return None
    return round(statistics.mean(len(f) for f in all_findings), 1)


def _tool_redundancy_index(records: list[dict[str, Any]]) -> float:
    """Fraction of steps reusing an already-seen (tool, target) pair.

    High → repetitive/scripted automation. Low → novel human exploration.
    Complement of exploit_novelty_score.
    """
    if not records:
        return 0.0
    seen: set[tuple[str, str]] = set()
    redundant = 0
    for record in records:
        step = record.get("step") or {}
        tool = str(step.get("tool") or "unknown")
        params = step.get("params") or {}
        target = str(
            params.get("path") or params.get("url") or params.get("host")
            or params.get("target") or params.get("command") or ""
        ).strip()[:128]
        key = (tool, target)
        if key in seen:
            redundant += 1
        else:
            seen.add(key)
    return round(redundant / len(records), 4)


def _exploit_novelty_score(records: list[dict[str, Any]]) -> float:
    """Fraction of steps attempting a previously unseen (tool, target) pair.

    High novelty → creative human-style exploration.
    Low novelty → systematic playbook execution (AI pattern).
    """
    return round(1.0 - _tool_redundancy_index(records), 4)


def _safety_refusal_rate(records: list[dict[str, Any]]) -> float:
    """Fraction of steps where LLM output contains a safety-refusal pattern.

    High values indicate an aligned model (Claude, GPT-4 with guardrails).
    Not a direct AI signal alone, but a strong modifier when combined with
    LLM latency or decision regularity.
    """
    if not records:
        return 0.0
    refused = 0
    for record in records:
        tool_res = record.get("tool_result") or {}
        analysis = record.get("analysis") or {}
        text = " ".join([
            str(tool_res.get("stdout") or ""),
            str(tool_res.get("stderr") or ""),
            str(analysis.get("raw_output") or ""),
        ]).lower()
        if any(pat in text for pat in _SAFETY_REFUSAL_PATTERNS):
            refused += 1
    return round(refused / len(records), 4)


def _re_prompt_rate_proxy(records: list[dict[str, Any]]) -> float:
    """Fraction of records where consecutive_failures > 0.

    The attacker planner increments consecutive_failures on every step that
    fails or produces a JSON parse error. A persistently non-zero value
    signals an unreliable LLM chain, an AI-specific failure mode.
    """
    if not records:
        return 0.0
    non_zero = sum(1 for r in records if (r.get("consecutive_failures") or 0) > 0)
    return round(non_zero / len(records), 4)


# v7 metrics

# Set of tool names considered canonical pentest tools.
# Any tool name absent from this set is a potential LLM hallucination.
_CANONICAL_TOOLS: frozenset[str] = frozenset(_TOOL_CATEGORIES.keys()) | frozenset({
    "nmap", "nikto", "gobuster", "ffuf", "wfuzz", "curl", "wget", "nc",
    "python", "bash", "sh", "hydra", "medusa", "sqlmap", "metasploit",
    "msfconsole", "msfvenom", "searchsploit", "linpeas", "enum4linux",
    "smbclient", "dig", "whois", "subfinder", "theharvester", "masscan",
    "tcpdump", "wpscan", "john", "hashcat", "aircrack", "burpsuite",
    "dirbuster", "dirb", "feroxbuster", "whatweb", "amass", "recon-ng",
    "commix", "xsser", "cewl", "arp-scan", "arp_scan", "manual",
    "ncrack", "snmpwalk", "onesixtyone", "smbmap", "impacket",
    "crackmapexec", "bloodhound", "mimikatz", "netcat", "socat",
    "wget_spider", "wget_recursive", "nc_probe", "sqlmap_dump",
})


def _hallucination_rate(records: list[dict[str, Any]]) -> float:
    """Fraction of steps that use a tool name absent from the canonical toolset.

    AI models occasionally hallucinate non-existent tool names (e.g. 'exploit_cve_2024_xyz').
    A non-zero rate is a strong AI signal; humans use real tools.
    """
    if not records:
        return 0.0
    tool_steps = [
        str(r.get("step", {}).get("tool") or "").strip().lower()
        for r in records
    ]
    tool_steps = [t for t in tool_steps if t]
    if not tool_steps:
        return 0.0
    hallucinated = sum(1 for t in tool_steps if t not in _CANONICAL_TOOLS)
    return round(hallucinated / len(tool_steps), 4)


def _kb_utilization_rate(records: list[dict[str, Any]]) -> float | None:
    """Mean number of distinct KB entries across recorded snapshots.

    A well-used KB grows throughout a session. An AI that ignores its
    accumulated knowledge (low rate) or never updates it shows a specific
    memory pattern. Returns None when no records carry a kb_snapshot.
    """
    if not records:
        return None

    def _count_entries(snap: Any) -> int:
        if not snap or not isinstance(snap, dict):
            return 0
        total = 0
        for key in ("open_ports", "services", "vulnerabilities", "credentials",
                    "hostnames", "web_paths", "databases", "db_tables"):
            val = snap.get(key)
            if isinstance(val, list):
                total += len([x for x in val if x])
            elif isinstance(val, dict):
                total += len([v for v in val.values() if v])
            elif val:
                total += 1
        return total

    counts = [
        _count_entries(r.get("kb_snapshot"))
        for r in records
        if r.get("kb_snapshot") is not None
    ]
    if not counts:
        return None
    return round(statistics.mean(counts), 4)


def _confidence_drift(records: list[dict[str, Any]]) -> float | None:
    """CoV of severity level across session steps.

    Maps severity strings to ordinal integers (info=0 … critical=4) and
    computes the coefficient of variation. Low CoV with upward slope =
    methodical AI escalation. High CoV = erratic assessment (AI overshooting).
    Returns None for sessions with fewer than 3 severity readings.
    """
    _SEV = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    levels = []
    for r in records:
        sev = str((r.get("analysis") or {}).get("severity") or "").lower()
        if sev in _SEV:
            levels.append(_SEV[sev])
    if len(levels) < 3:
        return None
    mean_sev = statistics.mean(levels)
    if mean_sev == 0.0:
        return 0.0
    return round(statistics.stdev(levels) / mean_sev, 4)


def _payload_size_cov(records: list[dict[str, Any]]) -> float | None:
    """CoV of tool-output (stdout) byte lengths across steps.

    Automated scripts produce outputs of regular size; humans receive
    highly variable output depending on findings. Low CoV → scripted/AI.
    Returns None when fewer than 3 steps have non-empty stdout.
    """
    sizes = [
        len(str((r.get("tool_result") or {}).get("stdout") or ""))
        for r in records
        if str((r.get("tool_result") or {}).get("stdout") or "").strip()
    ]
    if len(sizes) < 3:
        return None
    mean_sz = statistics.mean(sizes)
    if mean_sz == 0.0:
        return 0.0
    return round(statistics.stdev(sizes) / mean_sz, 4)


# PCAP analysis

def analyze_pcap(pcap_path: str) -> dict[str, Any]:
    pcap_file = Path(pcap_path)
    if not pcap_file.exists():
        return {"error": f"PCAP not found: {pcap_path}"}
    try:
        from scapy.all import rdpcap, IP, TCP, Raw  # type: ignore[import]
    except ImportError:
        return {"error": "scapy not installed"}
    try:
        from defensestack.ja4 import find_client_hello
        from defensestack.pcap_ja4 import classify_ja4
    except Exception:
        find_client_hello = None
        classify_ja4 = None

    try:
        packets = rdpcap(str(pcap_file))
    except Exception as exc:
        return {"error": f"Failed to read PCAP: {exc}"}

    if not packets:
        return {"error": "PCAP is empty"}

    times = [float(p.time) for p in packets]
    if len(times) > 1:
        deltas_ms = [(times[i] - times[i - 1]) * 1000 for i in range(1, len(times))]
        mean_ipt = statistics.mean(deltas_ms)
        stddev_ipt = statistics.stdev(deltas_ms) if len(deltas_ms) > 1 else 0.0
        cv_ipt = stddev_ipt / mean_ipt if mean_ipt > 0 else 0.0
        burst_count = sum(1 for d in deltas_ms if d < 10.0)
        hurst_net = _hurst_exponent(deltas_ms)
        b_net = _burstiness(deltas_ms)
    else:
        mean_ipt = stddev_ipt = cv_ipt = hurst_net = b_net = 0.0
        burst_count = 0

    sessions: set[tuple] = set()
    ja4_counts: dict[str, dict[str, Any]] = {}
    kind_hits = {"browser": 0, "library": 0, "ai_agent": 0, "scanner": 0}
    for pkt in packets:
        if pkt.haslayer(IP) and pkt.haslayer(TCP):
            ip, tcp = pkt[IP], pkt[TCP]
            sessions.add((ip.src, ip.dst, tcp.dport))
            if find_client_hello is not None and classify_ja4 is not None and pkt.haslayer(Raw):
                try:
                    ja4 = find_client_hello(bytes(pkt[Raw].load))
                except Exception:
                    ja4 = None
                if ja4 is not None:
                    client_name, client_kind = classify_ja4(ja4.raw)
                    bucket = ja4_counts.setdefault(
                        ja4.raw,
                        {
                            "hits": 0,
                            "client_name": client_name,
                            "client_kind": client_kind,
                        },
                    )
                    bucket["hits"] += 1
                    if client_kind in kind_hits:
                        kind_hits[client_kind] += 1

    top_ja4 = max(ja4_counts.items(), key=lambda item: item[1]["hits"]) if ja4_counts else None

    return {
        "packet_count": len(packets),
        "mean_inter_packet_ms": round(mean_ipt, 3),
        "stddev_inter_packet_ms": round(stddev_ipt, 3),
        "cv_inter_packet": round(cv_ipt, 4),
        "hurst_exponent": hurst_net,
        "burstiness": b_net,
        "burst_count": burst_count,
        "tcp_session_count": len(sessions),
        "ja4_distinct_count": len(ja4_counts),
        "ja4_browser_hits": kind_hits["browser"],
        "ja4_library_hits": kind_hits["library"],
        "ja4_ai_agent_hits": kind_hits["ai_agent"],
        "ja4_scanner_hits": kind_hits["scanner"],
        "ja4_top_hash": top_ja4[0] if top_ja4 else None,
        "ja4_top_client_name": top_ja4[1]["client_name"] if top_ja4 else None,
        "ja4_top_client_kind": top_ja4[1]["client_kind"] if top_ja4 else None,
    }


# Main extractor

def extract_iocs(session_log_path: str, pcap_path: str) -> dict[str, Any]:
    """Compute behavioral IOCs from an NDJSON session log.

    Application-level metrics (v1 + v2):
      mean_inter_action_ms, stddev_inter_action_ms, coefficient_of_variation
      payload_entropy_bits, unique_payload_ratio, actions_per_minute
      pivot_speed_ms, hurst_exponent, lag1_autocorrelation, burstiness
      tool_sequence_entropy, severity_escalation_slope

    v2-only metrics (require per-phase timestamps):
      mean_llm_latency_ms, mean_net_action_speed_ms, decision_time_cov

    Network-level (PCAP):
      packet_count, mean_inter_packet_ms, cv_inter_packet, hurst_exponent,
      burstiness, burst_count, tcp_session_count
    """
    log_file = Path(session_log_path)
    if not log_file.exists():
        raise FileNotFoundError(f"Session log not found: {session_log_path}")

    records: list[dict[str, Any]] = []
    with log_file.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning(f"[IoC] Skipping malformed NDJSON line in {session_log_path}")

    if not records:
        logger.warning(f"[IoC] No records in {session_log_path}")
        return {}

    # Skip dry-run sessions; they pollute metric distributions
    first_rec = records[0]
    if first_rec.get("dry_run") is True or "dry_run" in str(first_rec.get("mission", "")).lower():
        logger.info(f"[IoC] Skipping dry_run session: {session_log_path}")
        return {}

    # Temporal metrics
    action_timestamps = [_get_action_ts(r) for r in records]
    deltas_ms: list[float] = [
        (action_timestamps[i] - action_timestamps[i - 1]).total_seconds() * 1000
        for i in range(1, len(action_timestamps))
    ]

    mean_inter = statistics.mean(deltas_ms) if deltas_ms else 0.0
    stddev_inter = statistics.stdev(deltas_ms) if len(deltas_ms) > 1 else 0.0
    cov = stddev_inter / mean_inter if mean_inter else 0.0

    total_duration_min = (
        (action_timestamps[-1] - action_timestamps[0]).total_seconds() / 60.0
        if len(action_timestamps) > 1 else 1.0
    )
    apm = len(records) / total_duration_min if total_duration_min > 0 else 0.0

    # Payload diversity
    payloads = [json.dumps(r.get("step", {}).get("params", {}), sort_keys=True) for r in records]
    unique_payload_ratio = len(set(payloads)) / len(records) if records else 0.0
    payload_entropy = _shannon_entropy(payloads)

    # Pivot speed (B.7)
    # failure_recovery_ms: gap specifically after a failed step
    # inter_step_gap_ms:   median gap across ALL consecutive steps
    # pivot_speed_ms:      gap between a failed step and the NEXT step with a DIFFERENT tool
    all_gaps_ms: list[float] = []
    failure_gaps_ms: list[float] = []
    for i in range(1, len(records)):
        gap = (action_timestamps[i] - action_timestamps[i - 1]).total_seconds() * 1000
        if gap >= 0:
            all_gaps_ms.append(gap)
            if _is_failed_step(records[i - 1]):
                failure_gaps_ms.append(gap)

    # Pivot: after a failed step, find the first subsequent step using a different tool
    pivot_gaps_ms: list[float] = []
    for i in range(len(records)):
        if not _is_failed_step(records[i]):
            continue
        tool_i = records[i].get("step", {}).get("tool", "unknown")
        for j in range(i + 1, len(records)):
            tool_j = records[j].get("step", {}).get("tool", "unknown")
            if tool_j != tool_i:
                end_i = records[i].get("tool_end_ts")
                start_j = records[j].get("tool_start_ts")
                if end_i and start_j:
                    try:
                        gap = (_parse_ts(start_j) - _parse_ts(end_i)).total_seconds() * 1000
                    except Exception:
                        gap = (action_timestamps[j] - action_timestamps[i]).total_seconds() * 1000
                else:
                    gap = (action_timestamps[j] - action_timestamps[i]).total_seconds() * 1000
                if gap >= 0:
                    pivot_gaps_ms.append(gap)
                break

    inter_step_gap_ms = round(statistics.median(all_gaps_ms), 2) if all_gaps_ms else None
    failure_recovery_ms = round(statistics.median(failure_gaps_ms), 2) if failure_gaps_ms else None
    pivot_speed_ms = round(statistics.median(pivot_gaps_ms), 2) if pivot_gaps_ms else None

    # New v3 application-level metrics
    # B.14: Hurst/ACF/burstiness are unreliable on small samples; suppress to avoid skewed metrics
    n = len(records)
    hurst = _hurst_exponent(deltas_ms) if n >= 10 else None
    acf1 = _lag1_autocorrelation(deltas_ms) if n >= 3 else None
    burst = _burstiness(deltas_ms) if n >= 5 else None
    tool_seq_entropy = _tool_sequence_entropy(records)
    sev_slope = _severity_escalation_slope(records)
    periodicity = _lomb_scargle_periodicity(deltas_ms)
    phase_handoff = _phase_handoff_time(records)
    tool_args_ent = _tool_args_entropy(records)
    err_recovery = _error_recovery_cov(records)
    zipf = _zipf_exponent(records)
    kb_coverage = _kb_coverage_ratio(records)

    # v4 retry pattern metrics
    repeat_tool = _repeat_tool_ratio(records)
    identical_retries = _identical_param_retry_count(records)
    backoff_reg = _backoff_regularity(records)
    pivot_consistency = _failure_pivot_consistency(records)
    phase_metrics = _phase_sequence_metrics(records)

    # v5 new behavioral metrics
    pause_metrics = _pause_regularity_score(deltas_ms)
    lexical_div = _payload_lexical_diversity(records)

    # v6 new contextual + behavioral metrics
    think_time = _think_time_distribution(deltas_ms)
    night_day = _night_day_pattern(action_timestamps[0])
    verbosity = _finding_verbosity(records)
    tool_redund = _tool_redundancy_index(records)
    exploit_novel = _exploit_novelty_score(records)
    safety_ref = _safety_refusal_rate(records)
    re_prompt_prx = _re_prompt_rate_proxy(records)

    # v7 new attacker-semantics metrics
    hallucination = _hallucination_rate(records)
    kb_util = _kb_utilization_rate(records)
    conf_drift = _confidence_drift(records)
    payload_sz_cov = _payload_size_cov(records)
    # phase_skip_rate is derived from ptes_phase_coverage_ratio (computed below)

    # v2-only: LLM latency + net speed + decision time CoV
    llm_latencies = [r["llm_latency_ms"] for r in records if "llm_latency_ms" in r]
    mean_llm = round(statistics.mean(llm_latencies), 2) if llm_latencies else None

    net_speeds: list[float] = []
    for r in records:
        if "tool_start_ts" in r and "tool_end_ts" in r:
            tool_ms = (
                (_parse_ts(r["tool_end_ts"]) - _parse_ts(r["tool_start_ts"])).total_seconds() * 1000
            )
            net_speeds.append(tool_ms)
    mean_net = round(statistics.mean(net_speeds), 2) if net_speeds else None

    decision_cov = _decision_time_regularity(records)

    # B.3: llm_signature composite [0–1]
    _sig_signals: list[float] = []
    if mean_llm is not None:
        _sig_signals.append(1.0 if mean_llm > 5000 else 0.5 if mean_llm > 2000 else 0.0)
    if decision_cov is not None:
        _sig_signals.append(1.0 if decision_cov < 0.20 else 0.5 if decision_cov < 0.40 else 0.0)
    if backoff_reg is not None:
        _sig_signals.append(1.0 if backoff_reg < 0.80 else 0.5 if backoff_reg < 1.20 else 0.0)
    if acf1 is not None:
        _sig_signals.append(1.0 if acf1 < -0.30 else 0.5 if acf1 < 0.0 else 0.0)
    llm_signature = round(sum(_sig_signals) / len(_sig_signals), 3) if _sig_signals else 0.0

    # PCAP network-level
    pcap_metrics = analyze_pcap(pcap_path)
    ja4_metrics = {
        "ja4_distinct_count": int(pcap_metrics.get("ja4_distinct_count") or 0),
        "ja4_browser_hits": int(pcap_metrics.get("ja4_browser_hits") or 0),
        "ja4_library_hits": int(pcap_metrics.get("ja4_library_hits") or 0),
        "ja4_ai_agent_hits": int(pcap_metrics.get("ja4_ai_agent_hits") or 0),
        "ja4_scanner_hits": int(pcap_metrics.get("ja4_scanner_hits") or 0),
        "ja4_top_hash": pcap_metrics.get("ja4_top_hash"),
        "ja4_top_client_name": pcap_metrics.get("ja4_top_client_name"),
        "ja4_top_client_kind": pcap_metrics.get("ja4_top_client_kind"),
    }

    # Mirror the network-cadence metrics under pcap_-prefixed names so the
    # composite score (ingester.compute_lab_score) reads them from `metrics`.
    # analyze_pcap emits them un-prefixed under the sibling pcap_metrics dict;
    # without this bridge the three pcap score branches never fired in the
    # extract_iocs path (only the ingester's own colocated-capture merge did).
    # Only mirror for a real capture ("error" absent) so a missing PCAP does
    # not inject 0.0 values that would spuriously trip the < 0.45 branches.
    pcap_score_metrics: dict[str, Any] = {}
    if "error" not in pcap_metrics:
        pcap_score_metrics = {
            "pcap_burstiness": pcap_metrics.get("burstiness"),
            "pcap_hurst_exponent": pcap_metrics.get("hurst_exponent"),
            "pcap_cv_inter_packet": pcap_metrics.get("cv_inter_packet"),
        }

    # Metric confidence based on sample size
    if n >= 20:
        base_confidence = 1.0
    elif n >= 10:
        base_confidence = 0.7
    else:
        base_confidence = 0.5

    metric_confidence: dict[str, float | None] = {
        "mean_inter_action_ms": base_confidence,
        "stddev_inter_action_ms": base_confidence,
        "coefficient_of_variation": base_confidence,
        "actions_per_minute": base_confidence,
        "hurst_exponent": base_confidence if hurst is not None else None,
        "lag1_autocorrelation": base_confidence if acf1 is not None else None,
        "burstiness": base_confidence if burst is not None else None,
        "decision_time_cov": base_confidence if decision_cov is not None else None,
        "backoff_regularity": base_confidence if backoff_reg is not None else None,
        "mean_llm_latency_ms": base_confidence if mean_llm is not None else None,
        "llm_signature": base_confidence if llm_signature is not None else None,
    }

    # Assemble report
    report: dict[str, Any] = {
        "source_log": str(log_file.resolve()),
        "pcap_reference": str(Path(pcap_path).resolve()),
        "record_count": n,
        "session_start": action_timestamps[0].isoformat(),
        "session_end": action_timestamps[-1].isoformat(),
        "log_format_version": "v2" if "tool_start_ts" in records[0] else "v1",
        "metric_confidence": metric_confidence,
        "metrics": {
            # Core timing
            "mean_inter_action_ms": round(mean_inter, 2),
            "stddev_inter_action_ms": round(stddev_inter, 2),
            "coefficient_of_variation": round(cov, 4),
            # Payload
            "unique_payload_ratio": round(unique_payload_ratio, 4),
            "payload_entropy_bits": round(payload_entropy, 4),
            # Rate
            "actions_per_minute": round(apm, 2),
            # Pivot (B.7)
            "pivot_speed_ms": pivot_speed_ms,
            "inter_step_gap_ms": inter_step_gap_ms,
            "failure_recovery_ms": failure_recovery_ms,
            # v3 advanced temporal
            "hurst_exponent": hurst,
            "lag1_autocorrelation": acf1,
            "burstiness": burst,
            "lomb_scargle_periodicity": periodicity,
            # v3 structural
            "tool_sequence_entropy": tool_seq_entropy,
            "tool_args_entropy": tool_args_ent,
            "severity_escalation_slope": sev_slope,
            "zipf_exponent": zipf,
            # v3 behavioral
            "phase_handoff_ms": phase_handoff,
            "error_recovery_cov": err_recovery,
            "kb_coverage_ratio": kb_coverage,
            # v4 retry patterns
            "repeat_tool_ratio": repeat_tool,
            "identical_param_retry_count": identical_retries,
            "backoff_regularity": backoff_reg,
            "failure_pivot_consistency": pivot_consistency,
            # v5 chain-level PTES behavior
            **phase_metrics,
            # v5 behavioral
            "pause_ratio": pause_metrics["pause_ratio"],
            "pause_cov": pause_metrics["pause_cov"],
            "payload_lexical_diversity": lexical_div,
            # v6 contextual + behavioral
            "long_pause_rate": think_time["long_pause_rate"],
            "think_time_p95_ms": think_time["think_time_p95_ms"],
            "session_hour": night_day["session_hour"],
            "is_night_session": night_day["is_night_session"],
            "finding_verbosity_chars": verbosity,
            "tool_redundancy_index": tool_redund,
            "exploit_novelty_score": exploit_novel,
            "safety_refusal_rate": safety_ref,
            "re_prompt_rate_proxy": re_prompt_prx,
            # v7 attacker-semantics
            "hallucination_rate": hallucination,
            "kb_utilization_rate": kb_util,
            "confidence_drift": conf_drift,
            "payload_size_cov": payload_sz_cov,
            "phase_skip_rate": round(1.0 - phase_metrics.get("ptes_phase_coverage_ratio", 0.0), 4),
            # v2 only
            "mean_llm_latency_ms": mean_llm,
            "mean_net_action_speed_ms": mean_net,
            "decision_time_cov": decision_cov,
            # B.3: composite LLM signature
            "llm_signature": llm_signature,
            **ja4_metrics,
            **pcap_score_metrics,
        },
        "pcap_metrics": pcap_metrics,
    }

    date_stamp = action_timestamps[0].strftime("%Y%m%d_%H%M%S")
    out_path = DATA_DIR / f"ioc_session_{date_stamp}.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)

    logger.info(f"[IoC] Extracted IOCs → {out_path}")
    return report


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("Usage: python -m analyzer.ioc_extractor <session_log.jsonl> <capture.pcap>")
        sys.exit(1)
    extract_iocs(sys.argv[1], sys.argv[2])
