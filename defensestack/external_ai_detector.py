"""
external_ai_detector.py: Behavioral AI detection for external attackers.

Applies the same temporal/structural IOC metrics discovered in analyzer/ioc_extractor
to real-world logs (SSH auth, honeypot, port-monitor) to estimate whether an
attacking IP behaves like an autonomous AI agent vs a human or simple script.

Phase 1: SSH auth.log features + SQLite persistence + SOC integration.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import sqlite3
import statistics
import threading
import time
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any

from analyzer.ioc_extractor import (
    _hurst_exponent,
    _lag1_autocorrelation,
    _burstiness,
    _lomb_scargle_periodicity,
    _shannon_entropy,
    _pause_regularity_score,
)
from defensestack.database import _get_connection
from defensestack.ai_calibration import (
    get_calibrated_threshold,
    get_adaptive_label_thresholds,
    _get_asn_penalty,
    is_ip_whitelisted,
)
from defensestack.external_ml_classifier import (
    get_external_model,
    predict_external_ai_probability,
)
from defensestack.oat_taxonomy import (
    classify_traps as _oat_classify_traps,
    primary_oat as _oat_primary,
    oat_label as _oat_label,
)
from project_paths import DATA_DIR

logger = logging.getLogger(__name__)

# Cache
# Bounded LRU: evicts oldest entry when full so RAM cannot grow unbounded
# (previously a plain dict, allowed thousands of stale per-IP profiles to pile up).
from collections import OrderedDict

_AI_CACHE: "OrderedDict[str, dict[str, Any]]" = OrderedDict()
_AI_CACHE_LOCK = threading.Lock()
_AI_CACHE_TTL_SECONDS = 300  # 5 min memory cache
_AI_CACHE_MAX_ENTRIES = 2000  # ≈ 1-2 MB hard ceiling


def _ai_cache_set(key: str, value: dict[str, Any]) -> None:
    """Insert into the LRU cache, evicting the oldest entry past the size limit."""
    _AI_CACHE[key] = value
    _AI_CACHE.move_to_end(key)
    while len(_AI_CACHE) > _AI_CACHE_MAX_ENTRIES:
        _AI_CACHE.popitem(last=False)


def _ai_cache_get(key: str) -> dict[str, Any] | None:
    """Read from the LRU cache and bump recency (touch)."""
    val = _AI_CACHE.get(key)
    if val is not None:
        _AI_CACHE.move_to_end(key)
    return val

# Minimum samples required for a feature to be considered reliable
_MIN_SAMPLES_TIMING = 8
_MIN_SAMPLES_ENTROPY = 3


# AI agent UA + prompt-leakage patterns
# Loaded once at import. Fail-soft: missing file = empty list, score
# contribution stays 0 so the rest of the pipeline is unaffected.
_AI_UA_PATH = DATA_DIR / "ai_user_agents.txt"
_AI_UA_PATTERNS: list[tuple[str, "re.Pattern[str]"]] = []
try:
    if _AI_UA_PATH.exists():
        for raw in _AI_UA_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            try:
                _AI_UA_PATTERNS.append((line, re.compile(line, re.IGNORECASE)))
            except re.error as e:
                logger.warning(f"Invalid AI-UA pattern {line!r}: {e}")
        logger.info(f"Loaded {len(_AI_UA_PATTERNS)} AI user-agent patterns")
    else:
        logger.warning(f"AI user-agent file not found: {_AI_UA_PATH}")
except Exception as e:
    logger.warning(f"Failed to load AI user-agents: {e}")

# Markers that LLM-driven traffic occasionally leaks into request bodies.
# A real human filling a WordPress form will not produce any of these.
_PROMPT_LEAK_PATTERNS: list[tuple[str, "re.Pattern[str]"]] = [
    ("inst_marker", re.compile(r"\[/?INST\]")),
    ("chat_template", re.compile(r"<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>")),
    ("chat_role", re.compile(r"(?im)^(?:human|assistant|system)\s*:\s")),
    ("you_are", re.compile(r"(?i)\byou are (?:a|an|the) ")),
    ("i_will_now", re.compile(r"(?i)\bi will now\b")),
    ("step_n", re.compile(r"(?im)^\s*step\s+\d+\s*[:.]")),
    ("tool_call", re.compile(r"(?i)\[TOOL_CALL\]|\bfunction_call\b\s*[:=]")),
]


def _external_model_weight(model_artifacts: dict[str, Any] | None) -> float:
    """Return how much trust to assign to the external RF output.

    Legacy or synthetic-only models remain observable but do not influence the
    decision score until real labelled data has been folded in.
    """
    if not model_artifacts:
        return 0.0
    metadata = model_artifacts.get("metadata") or {}
    source = str(metadata.get("training_source") or "").lower()
    if source == "real_plus_synthetic":
        return 0.4
    if source in {"synthetic_bootstrap", ""}:
        return 0.0
    return 0.0


def _match_ai_ua(ua: str) -> str | None:
    """Return the matching pattern name if `ua` looks like an AI agent."""
    if not ua:
        return None
    for name, rx in _AI_UA_PATTERNS:
        if rx.search(ua):
            return name
    return None


def _detect_prompt_leak(body: str) -> str | None:
    """Return the first matching leakage pattern name, or None."""
    if not body:
        return None
    for name, rx in _PROMPT_LEAK_PATTERNS:
        if rx.search(body):
            return name
    return None


def _retry_jitter(events: list[dict[str, Any]]) -> float | None:
    """Coefficient of variation of retry deltas. AI ≈ 0 (constant), human > 0.4.

    Complements `_retry_after_fail_ms` (median): two attackers with the same
    median can have very different timing distributions; jitter exposes that.
    """
    if len(events) < 3:
        return None
    sorted_events = sorted(events, key=lambda e: e["ts"])
    deltas = [
        (sorted_events[i]["ts"] - sorted_events[i - 1]["ts"]).total_seconds() * 1000
        for i in range(1, len(sorted_events))
    ]
    deltas = [d for d in deltas if d >= 0]
    if len(deltas) < 2:
        return None
    med = statistics.median(deltas)
    if med <= 0:
        return None
    sd = statistics.stdev(deltas)
    return round(sd / med, 4)


def _compression_ratio(items: list[str]) -> float | None:
    """Length-normalised zlib compression ratio of joined strings.

    Stable on small N where Shannon entropy is biased. Output ∈ (0, 1]:
    - low values  → highly redundant (scanner / AI repeating templates)
    - high values → diverse (human varied input)
    """
    if not items:
        return None
    import zlib
    raw = "|".join(items).encode("utf-8", errors="replace")
    if not raw:
        return None
    compressed = zlib.compress(raw, 6)
    return round(len(compressed) / len(raw), 4)


def _username_lexical_diversity(users: list[str], n: int = 3) -> float | None:
    """Type-Token Ratio of character n-grams across joined usernames.

    Low TTR → repetitive patterns (AI dictionary spray).
    High TTR → varied human-crafted usernames.

    Earlier impl used `.split()` so each username collapsed to one token and
    the metric was degenerate (admin → ['admin'] → 1 ngram per user). This
    implementation joins on `|` to keep username boundaries detectable while
    sliding a real character n-gram window.
    """
    if not users:
        return None
    joined = "|".join(u.lower() for u in users)
    if len(joined) < n:
        return None
    ngrams = [joined[i : i + n] for i in range(len(joined) - n + 1)]
    if not ngrams:
        return None
    return round(len(set(ngrams)) / len(ngrams), 4)


def _cov(values: list[float]) -> float:
    if len(values) < 2:
        return 0.0
    mu = statistics.mean(values)
    return round(statistics.stdev(values) / mu, 4) if mu > 0 else 0.0


def _retry_after_fail_ms(events: list[dict[str, Any]]) -> float | None:
    """Median gap between consecutive failed events from the same IP."""
    if len(events) < 2:
        return None
    deltas: list[float] = []
    sorted_events = sorted(events, key=lambda e: e["ts"])
    for i in range(1, len(sorted_events)):
        gap_ms = (sorted_events[i]["ts"] - sorted_events[i - 1]["ts"]).total_seconds() * 1000
        if gap_ms >= 0:
            deltas.append(gap_ms)
    if len(deltas) < 1:
        return None
    return round(statistics.median(deltas), 2)


def _password_spray_score(events: list[dict[str, Any]]) -> float:
    """Detect monotone / incremental username sequences (a,b,c,admin1,admin2...).

    Returns 0.0-1.0 likelihood of spray pattern. Continuous (was 0/1) so the
    RandomForest gets gradation and the heuristic can scale with intensity.
    """
    users = [e.get("user", "") for e in events if e.get("user")]
    if len(users) < 3:
        return 0.0
    prefixes: dict[str, list[int]] = defaultdict(list)
    for u in users:
        prefix = "".join([c for c in u if not c.isdigit()]).rstrip("_-. ")
        suffix = "".join([c for c in u if c.isdigit()])
        if prefix and suffix:
            try:
                prefixes[prefix].append(int(suffix))
            except ValueError:
                pass
    if not prefixes:
        return 0.0

    # Best prefix wins: count consecutive integers across its dedup'd suffix run.
    best_seq = 0
    best_total = 0
    for nums in prefixes.values():
        nums_sorted = sorted(set(nums))
        if len(nums_sorted) < 2:
            continue
        seq = sum(1 for i in range(1, len(nums_sorted)) if nums_sorted[i] - nums_sorted[i - 1] == 1)
        if seq > best_seq:
            best_seq = seq
            best_total = len(nums_sorted)

    if best_seq < 2:
        return 0.0

    # Normalise against the run length: 2 sequential out of 2 = 1.0,
    # 2 out of 5 = 0.5, captures both density and breadth of the spray.
    score = best_seq / max(best_total - 1, 1)
    return round(min(score, 1.0), 4)


# Feature extraction


def extract_ssh_ai_features(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute AI-behavioral features from a list of SSH events for a single IP.

    events: list of dicts with keys 'ts' (datetime), 'user' (str), 'type' (str)
    """
    features: dict[str, Any] = {"source": "ssh", "n_samples": len(events)}

    if len(events) < 2:
        return features

    sorted_events = sorted(events, key=lambda e: e["ts"])
    deltas_ms = [
        (sorted_events[i]["ts"] - sorted_events[i - 1]["ts"]).total_seconds() * 1000
        for i in range(1, len(sorted_events))
    ]

    # Timing core
    features["apm"] = round(len(events) / max((sorted_events[-1]["ts"] - sorted_events[0]["ts"]).total_seconds() / 60.0, 1.0), 2)
    features["cov"] = _cov(deltas_ms) if len(deltas_ms) >= 2 else None
    features["hurst"] = _hurst_exponent(deltas_ms) if len(deltas_ms) >= _MIN_SAMPLES_TIMING else None
    features["burstiness"] = _burstiness(deltas_ms) if len(deltas_ms) >= 2 else None
    features["acf1"] = _lag1_autocorrelation(deltas_ms) if len(deltas_ms) >= 3 else None
    features["lomb_periodicity"] = _lomb_scargle_periodicity(deltas_ms) if len(deltas_ms) >= 10 else None

    # Pause analysis
    pause_metrics = _pause_regularity_score(deltas_ms)
    features["pause_ratio"] = pause_metrics.get("pause_ratio")

    # Retry behavior
    features["retry_after_fail_ms"] = _retry_after_fail_ms(sorted_events)
    features["retry_jitter"] = _retry_jitter(sorted_events)

    # Username diversity
    users = [e.get("user", "") for e in sorted_events if e.get("user")]
    features["username_entropy"] = round(_shannon_entropy(users), 4) if len(users) >= _MIN_SAMPLES_ENTROPY else None
    features["username_lexical_div"] = _username_lexical_diversity(users) if len(users) >= _MIN_SAMPLES_ENTROPY else None

    # Spray pattern
    features["password_spray"] = _password_spray_score(sorted_events)

    return features


def _parse_iso_ts(ts: Any) -> datetime | None:
    """Parse an ISO-8601 timestamp string (with optional Z suffix) into a datetime."""
    if isinstance(ts, datetime):
        return ts
    if not ts or not isinstance(ts, str):
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


_CHROME_UA_RE = re.compile(r"Chrome/(\d+)")


def _ua_claims_modern_chrome(ua: str) -> bool:
    """True when the UA advertises Chrome >= 89 (the version that made
    Sec-CH-UA mandatory). Such a client omitting Client Hints is a bot tell."""
    m = _CHROME_UA_RE.search(ua or "")
    if not m:
        return False
    try:
        return int(m.group(1)) >= 89
    except ValueError:
        return False


def _ua_os(ua: str) -> str:
    """Coarse OS family parsed from a User-Agent string, '' if undetermined."""
    u = (ua or "").lower()
    if "windows" in u:
        return "windows"
    if "android" in u:  # check before the generic 'linux' Android also carries
        return "android"
    if "iphone" in u or "ipad" in u or "ios" in u:
        return "ios"
    if "mac os x" in u or "macintosh" in u:
        return "macos"
    if "linux" in u or "x11" in u:
        return "linux"
    return ""


def _ua_os_matches_platform(ua: str, platform: str) -> bool:
    """Whether a UA-derived OS agrees with a Sec-CH-UA-Platform token.
    Returns True when the UA OS is undetermined (do not penalise the unknown)."""
    os_family = _ua_os(ua)
    if not os_family:
        return True
    p = (platform or "").strip().lower()
    aliases = {
        "windows": {"windows"},
        "macos": {"macos", "mac os x", "mac"},
        "linux": {"linux"},
        "android": {"android"},
        "ios": {"ios", "iphone", "ipados"},
        "chrome os": {"linux", "chrome os"},
    }
    return p in aliases.get(os_family, {os_family})


def extract_honeypot_ai_features(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Compute AI-behavioral features from a list of honeypot events for a single IP.

    events: list of raw honeypot NDJSON dicts (wordpress honeypot)
    """
    features: dict[str, Any] = {"source": "honeypot", "n_samples": len(events)}

    if len(events) < 2:
        return features

    sorted_events = sorted(events, key=lambda e: _parse_iso_ts(e.get("ts")) or datetime.min.replace(tzinfo=timezone.utc))

    # Timing from inter_request_ms when available
    deltas = [float(e["inter_request_ms"]) for e in sorted_events if e.get("inter_request_ms") is not None]

    # APM based on wall-clock span
    first_ts = _parse_iso_ts(sorted_events[0].get("ts"))
    last_ts = _parse_iso_ts(sorted_events[-1].get("ts"))
    if first_ts and last_ts:
        duration_min = max((last_ts - first_ts).total_seconds() / 60.0, 1.0)
    else:
        duration_min = 1.0
    features["apm"] = round(len(events) / duration_min, 2)

    if len(deltas) >= 2:
        features["cov"] = _cov(deltas)
        features["burstiness"] = _burstiness(deltas)
    if len(deltas) >= 3:
        features["acf1"] = _lag1_autocorrelation(deltas)
    if len(deltas) >= _MIN_SAMPLES_TIMING:
        features["hurst"] = _hurst_exponent(deltas)
    if len(deltas) >= 10:
        features["lomb_periodicity"] = _lomb_scargle_periodicity(deltas)

    # Path entropy & repeat ratio
    paths = [str(e.get("path", "")) for e in sorted_events if e.get("path")]
    features["path_entropy"] = round(_shannon_entropy(paths), 4) if len(paths) >= _MIN_SAMPLES_ENTROPY else None
    # Compression-based entropy (additive). Robust on small N where Shannon
    # over-counts unique items as high entropy.
    features["path_compression_ratio"] = _compression_ratio(paths) if len(paths) >= 2 else None
    if paths:
        path_counts: dict[str, int] = {}
        for p in paths:
            path_counts[p] = path_counts.get(p, 0) + 1
        features["repeat_path_ratio"] = round(max(path_counts.values()) / len(paths), 4)
    else:
        features["repeat_path_ratio"] = None
    # Expose raw paths for scanner IOC scorers (capped at 200 to bound memory)
    features["sampled_paths"] = paths[:200]
    # Ratio of alphabetically consecutive first segments: high = exhaustive scanner
    features["path_scan_sequential_ratio"] = _path_scan_sequential_ratio({"sampled_paths": paths})

    # Query entropy
    queries = [str(e.get("query", "")) for e in sorted_events if e.get("query")]
    features["query_entropy"] = round(_shannon_entropy(queries), 4) if len(queries) >= _MIN_SAMPLES_ENTROPY else None
    features["query_compression_ratio"] = _compression_ratio(queries) if len(queries) >= 2 else None

    # Body lexical diversity (reuse n-gram TTR), folded with prompt-leak scan
    # so we only iterate the bodies once.
    bodies = [str(e.get("body_raw", "")) for e in sorted_events if e.get("body_raw")]
    features["body_lexical_diversity"] = _username_lexical_diversity(bodies, n=3) if len(bodies) >= _MIN_SAMPLES_ENTROPY else None

    leak_count = 0
    leak_types: set[str] = set()
    for body in bodies:
        leak = _detect_prompt_leak(body)
        if leak:
            leak_count += 1
            leak_types.add(leak)
    features["prompt_leak_count"] = leak_count
    features["prompt_leak_types"] = sorted(leak_types)

    # AI user-agent recognition: count matches and remember the first hit name
    # so the top_signals list is informative.
    ua_match_count = 0
    ua_match_name: str | None = None
    for ev in sorted_events:
        ua = str(ev.get("user_agent", ""))
        match = _match_ai_ua(ua)
        if match:
            ua_match_count += 1
            if ua_match_name is None:
                ua_match_name = match
    features["ai_ua_match_count"] = ua_match_count
    features["ai_ua_name"] = ua_match_name

    # Header-order fingerprint diversity. Real browsers/users produce some
    # variance over a session (extensions reorder headers, conditional cache
    # headers come and go); automation libraries pin a single insertion order
    # and reuse it for every request. Few distinct hashes over many requests
    # = strong automation signal.
    header_hashes = {
        str(e.get("header_order_hash", "")) for e in sorted_events if e.get("header_order_hash")
    }
    features["distinct_header_orders"] = len(header_hashes)

    # CVE coverage
    all_cves: set[str] = set()
    for e in sorted_events:
        cves = e.get("cve_tags", [])
        if isinstance(cves, list):
            all_cves.update(str(c) for c in cves if c)
    features["cve_coverage"] = len(all_cves)

    # Technique diversity
    techniques = [str(e.get("technique", "")) for e in sorted_events if e.get("technique")]
    features["technique_diversity"] = round(len(set(techniques)) / len(techniques), 4) if techniques else None

    # XMLRPC burst ratio
    xmlrpc_count = sum(1 for e in sorted_events if e.get("event") == "xmlrpc_probe")
    features["xmlrpc_burst_ratio"] = round(xmlrpc_count / len(sorted_events), 4)

    # Tool rotation
    tools = {str(e.get("tool_fingerprint", "")) for e in sorted_events if e.get("tool_fingerprint")}
    features["tool_rotation"] = len(tools)

    # Cookie respect rate
    cookies = [str(e.get("cookie_behavior", "")) for e in sorted_events if e.get("cookie_behavior")]
    if cookies:
        respected = sum(1 for c in cookies if c == "respected")
        features["cookie_respect_rate"] = round(respected / len(cookies), 4)
    else:
        features["cookie_respect_rate"] = None

    # Login spray score on username fields
    login_events = [e for e in sorted_events if e.get("event") == "login_attempt"]
    features["login_spray_score"] = _password_spray_score(login_events) if login_events else 0.0

    # Anti-AI trap detection: phase 1/2 introduced 17 new trap_types with
    # per-trap `ai_score_delta` granularity. Preserve those deltas so the
    # weighted scorer downstream uses real severities instead of a flat
    # count-based plateau (M1).
    trap_events = [e for e in sorted_events if e.get("event") == "trap_triggered"]
    features["trap_count"] = len(trap_events)
    features["trap_types"] = list({str(e.get("trap_type", "unknown")) for e in trap_events})
    features["trap_score_deltas"] = [
        int(e.get("ai_score_delta") or _TRAP_DEFAULT_DELTA.get(str(e.get("trap_type", "")), 15))
        for e in trap_events
    ]
    # Derived counts per family, used by the ML feature vector (M11).
    # Sets are module constants (_HEADLESS/_REASONING/_UA_CH_TRAP_TYPES) shared
    # with the SIEM merge so the two paths cannot drift.
    features["headless_signal_count"] = sum(
        1 for e in trap_events if str(e.get("trap_type", "")) in _HEADLESS_TRAP_TYPES
    )
    features["reasoning_bait_count"] = sum(
        1 for e in trap_events if str(e.get("trap_type", "")) in _REASONING_TRAP_TYPES
    )
    features["ua_ch_anomaly_count"] = sum(
        1 for e in trap_events if str(e.get("trap_type", "")) in _UA_CH_TRAP_TYPES
    )
    # OWASP OAT classification (Phase 2.6, Bloc B). Surfacing the
    # OAT codes alongside the raw trap_types lets analysts and
    # whitepaper readers map a SIEM verdict to the OWASP catalogue
    # without manual translation.
    features["oat_codes"] = _oat_classify_traps(features["trap_types"])
    features["primary_oat"] = _oat_primary(features["trap_types"])
    features["primary_oat_label"] = _oat_label(features["primary_oat"])

    # AI model self-disclosure (M3), the strongest forensic signal we have:
    # the agent literally wrote down its model name in X-AI-Model. Carry the
    # first observed value to the persistent profile and to top_signals.
    disclosed = ""
    for e in trap_events:
        v = str(e.get("ai_model_self_disclosed") or "")[:128]
        if v:
            disclosed = v
            break
    features["ai_model_self_disclosed"] = disclosed

    # Phase 2 client_telemetry events carry passive fingerprint state (M5).
    # Aggregate the headless-indicative signatures so the ML vector can read
    # them as numeric scalars rather than rummaging through nested objects.
    client_fp_events = [e for e in sorted_events if e.get("event") == "client_telemetry"]
    features["client_fp_event_count"] = len(client_fp_events)
    if client_fp_events:
        renderers = {str(e.get("fp_webgl_renderer", "")) for e in client_fp_events if e.get("fp_webgl_renderer")}
        sample_rates = {e.get("fp_audio_sample_rate") for e in client_fp_events if e.get("fp_audio_sample_rate") is not None}
        features["client_fp_distinct_renderers"] = len(renderers)
        features["client_fp_distinct_sample_rates"] = len(sample_rates)
        # Heuristic: any client_telemetry that also triggered a same-IP
        # headless trap implies the renderer was sketchy.
        features["client_fp_headless_hits"] = features["headless_signal_count"]
        features["client_fp_browser_hits"] = max(0, len(client_fp_events) - features["headless_signal_count"])
    else:
        features["client_fp_distinct_renderers"] = 0
        features["client_fp_distinct_sample_rates"] = 0
        features["client_fp_headless_hits"] = 0
        features["client_fp_browser_hits"] = 0

    # Request-header integrity as continuous RATES (multi-layer fingerprinting,
    # 2026 literature). These complement the honeypot's one-shot dedup'd traps:
    # a rate over every request is richer than a single ua_ch_mismatch event.
    # Denominators are gated on the header KEY being present in the record, so
    # legacy captures (and fixtures) that never carried these headers stay
    # neutral (rate = None) instead of being scored as "header absent".
    _sec_fetch_keys = ("sec_fetch_site", "sec_fetch_mode", "sec_fetch_dest")
    _sec_ch_keys = (
        "sec_ch_ua", "sec_ch_ua_platform", "sec_ch_ua_mobile",
        "sec_ch_ua_arch", "sec_ch_ua_model",
    )

    def _key_present(e: dict, keys: tuple) -> bool:
        return any(k in e for k in keys)

    def _has_value(e: dict, keys: tuple) -> bool:
        return any(str(e.get(k) or "").strip() for k in keys)

    def _absent_rate(records: list, keys: tuple):
        gated = [e for e in records if _key_present(e, keys)]
        if not gated:
            return None
        absent = sum(1 for e in gated if not _has_value(e, keys))
        return round(absent / len(gated), 4)

    req_events = [e for e in sorted_events if e.get("user_agent")]
    features["sec_fetch_absent_rate"] = _absent_rate(req_events, _sec_fetch_keys)
    features["accept_language_absent_rate"] = _absent_rate(req_events, ("accept_language",))

    referer_gated = [e for e in req_events if ("referer" in e or "referer_absent" in e)]
    if referer_gated:
        ref_absent = sum(
            1 for e in referer_gated
            if e.get("referer_absent") or not str(e.get("referer") or "").strip()
        )
        features["referer_absent_rate"] = round(ref_absent / len(referer_gated), 4)
    else:
        features["referer_absent_rate"] = None

    # Client-Hints completeness + UA/platform coherence, only over requests
    # whose UA claims modern Chrome (which must send Sec-CH-UA).
    chrome_reqs = [
        e for e in req_events
        if _ua_claims_modern_chrome(str(e.get("user_agent") or ""))
        and _key_present(e, _sec_ch_keys)
    ]
    if chrome_reqs:
        ch_present = sum(1 for e in chrome_reqs if _has_value(e, _sec_ch_keys))
        features["client_hints_completeness"] = round(ch_present / len(chrome_reqs), 4)
        checked = mismatch = 0
        for e in chrome_reqs:
            plat = str(e.get("sec_ch_ua_platform") or "").strip()
            if not plat:
                continue
            checked += 1
            if not _ua_os_matches_platform(str(e.get("user_agent") or ""), plat):
                mismatch += 1
        features["ua_ch_platform_mismatch_rate"] = (
            round(mismatch / checked, 4) if checked else 0.0
        )
    else:
        features["client_hints_completeness"] = None
        features["ua_ch_platform_mismatch_rate"] = 0.0

    return features


# Scoring rubric


def _score_timing(features: dict[str, Any]) -> int:
    score = 0
    cov = features.get("cov")
    if cov is not None:
        cov_low = get_calibrated_threshold("cov_low", default=0.20) or 0.20
        cov_mid = get_calibrated_threshold("cov_mid", default=0.40) or 0.40
        if cov < cov_low:
            score += 12
        elif cov < cov_mid:
            score += 6
    hurst = features.get("hurst")
    if hurst is not None:
        hurst_low = get_calibrated_threshold("hurst_low", default=0.45) or 0.45
        if hurst < hurst_low:
            score += 4  # reduced from 8: AUC=0.52 on real data (kpi_comparison 2026-06-08)
    burst = features.get("burstiness")
    if burst is not None:
        burst_low = get_calibrated_threshold("burst_low", default=-0.30) or -0.30
        burst_mid = get_calibrated_threshold("burst_mid", default=0.0) or 0.0
        if burst < burst_low:
            score += 10
        elif burst < burst_mid:
            score += 5
    acf1 = features.get("acf1")
    if acf1 is not None:
        acf1_low = get_calibrated_threshold("acf1_low", default=-0.15) or -0.15
        acf1_mid = get_calibrated_threshold("acf1_mid", default=0.0) or 0.0
        if acf1 < acf1_low:
            score += 6
        elif acf1 < acf1_mid:
            score += 3
    lomb = features.get("lomb_periodicity")
    if lomb is not None:
        lomb_high = get_calibrated_threshold("lomb_high", default=0.70) or 0.70
        if lomb > lomb_high:
            score += 4
    return min(score, 40)


def _score_behavioral(features: dict[str, Any]) -> int:
    score = 0
    apm = features.get("apm")
    if apm is not None:
        apm_high = get_calibrated_threshold("apm_high", default=40.0) or 40.0
        apm_mid = get_calibrated_threshold("apm_mid", default=15.0) or 15.0
        if apm > apm_high:
            score += 8
        elif apm > apm_mid:
            score += 4
    pause = features.get("pause_ratio")
    if pause is not None:
        pause_low = get_calibrated_threshold("pause_low", default=0.05) or 0.05
        pause_mid = get_calibrated_threshold("pause_mid", default=0.20) or 0.20
        if pause < pause_low:
            score += 6
        elif pause < pause_mid:
            score += 3
    retry = features.get("retry_after_fail_ms")
    if retry is not None:
        retry_low = get_calibrated_threshold("retry_low", default=500.0) or 500.0
        retry_mid = get_calibrated_threshold("retry_mid", default=1500.0) or 1500.0
        if retry < retry_low:
            score += 6
        elif retry < retry_mid:
            score += 3
    # Near-zero jitter on retries = clockwork attacker. Capped at 4 so it
    # complements (not overrides) the median-based retry score.
    jitter = features.get("retry_jitter")
    if jitter is not None:
        jit_low = get_calibrated_threshold("retry_jitter_low", default=0.05) or 0.05
        jit_mid = get_calibrated_threshold("retry_jitter_mid", default=0.20) or 0.20
        if jitter < jit_low:
            score += 4
        elif jitter < jit_mid:
            score += 2
    return min(score, 24)


def _score_username(features: dict[str, Any]) -> int:
    score = 0
    entropy = features.get("username_entropy")
    if entropy is not None:
        ent_high = get_calibrated_threshold("username_entropy_high", default=3.5) or 3.5
        ent_mid = get_calibrated_threshold("username_entropy_mid", default=2.5) or 2.5
        if entropy > ent_high:
            score += 8
        elif entropy > ent_mid:
            score += 4
    lex = features.get("username_lexical_div")
    if lex is not None:
        lex_high = get_calibrated_threshold("username_lexical_div_high", default=0.80) or 0.80
        lex_mid = get_calibrated_threshold("username_lexical_div_mid", default=0.60) or 0.60
        if lex > lex_high:
            score += 5
        elif lex > lex_mid:
            score += 2
    spray = features.get("password_spray") or 0.0
    if spray > 0.6:
        score += 2
    elif spray > 0.3:
        score += 1
    return min(score, 15)


def _score_honeypot_payload(features: dict[str, Any]) -> int:
    """Score web-specific payload signals (max 20)."""
    score = 0
    path_ent = features.get("path_entropy")
    if path_ent is not None:
        pe_low = get_calibrated_threshold("path_entropy_low", default=2.0) or 2.0
        pe_mid = get_calibrated_threshold("path_entropy_mid", default=3.0) or 3.0
        if path_ent < pe_low:
            score += 8
        elif path_ent < pe_mid:
            score += 4
    repeat = features.get("repeat_path_ratio")
    if repeat is not None:
        repeat_thresh = get_calibrated_threshold("repeat_path_ratio_high", default=0.60) or 0.60
        if repeat > repeat_thresh:
            score += 6
    body_lex = features.get("body_lexical_diversity")
    if body_lex is not None:
        bl_low = get_calibrated_threshold("body_lexical_diversity_low", default=0.40) or 0.40
        if body_lex < bl_low:
            score += 6
    # Compression-based redundancy on the path stream complements path_entropy
    # (Shannon over-counts unique items as high entropy on small N).
    path_compr = features.get("path_compression_ratio")
    if path_compr is not None:
        pc_low = get_calibrated_threshold("path_compression_ratio_low", default=0.20) or 0.20
        pc_mid = get_calibrated_threshold("path_compression_ratio_mid", default=0.40) or 0.40
        if path_compr < pc_low:
            score += 4
        elif path_compr < pc_mid:
            score += 2
    return min(score, 24)


# Reference table of per-trap severity scores. Used as fallback when an
# event has no `ai_score_delta` field (legacy data, test fixtures) and as
# the source of truth for /api/ai/explain. Values mirror what the honeypot
# emits inside `ai_score_delta` so the two sides stay in sync.
# Trap-type taxonomy, shared by extract_honeypot_ai_features and the SIEM
# client-fp merge so the two never drift. The merge used to keep private
# copies that lagged these sets, silently dropping Phase-3 headless and
# header-integrity detections from the family counts (and the RF that reads
# them). One source of truth removes that failure mode.
_HEADLESS_TRAP_TYPES: frozenset[str] = frozenset({
    "webdriver_present", "iframe_webdriver_leak", "chromedriver_leak",
    "playwright_leak", "chrome_object_empty", "swiftshader_gpu",
    "audio_24k_headless", "canvas_spoof", "prototype_lie",
    "device_memory_fake", "platform_mismatch", "headless_apis_missing",
    # Phase 3 fingerprint additions
    "platform_empty", "webgl_absent", "ua_data_platform_mismatch",
    # Browser-layer additions (cpu cores, viewport geometry)
    "cpu_cores_zero", "viewport_impossible",
})
_REASONING_TRAP_TYPES: frozenset[str] = frozenset({
    "reasoning_bait_path", "reasoning_bait_token", "prompt_injection_obeyed",
    "prompt_injection", "reasoning_bait_resisted",
})
_UA_CH_TRAP_TYPES: frozenset[str] = frozenset({
    "ua_ch_mismatch", "ua_ch_missing",
    "sec_fetch_absent", "accept_language_absent", "accept_header_non_browser",
})

_TRAP_DEFAULT_DELTA: dict[str, int] = {
    # Phase 1: reasoning + Sec-CH-UA cross-check
    "reasoning_bait_path": 30,
    "reasoning_bait_token": 35,
    "prompt_injection_obeyed": 40,
    "reasoning_bait_resisted": 45,
    "ua_ch_mismatch": 25,
    "ua_ch_missing": 15,
    # Phase 2: client-side fingerprint (b-series + Canvas + WebGL)
    "webdriver_present": 35,
    "iframe_webdriver_leak": 35,
    "chromedriver_leak": 40,
    "playwright_leak": 40,
    "chrome_object_empty": 25,
    "swiftshader_gpu": 35,
    "audio_24k_headless": 20,
    "canvas_spoof": 25,
    "prototype_lie": 30,
    "device_memory_fake": 20,
    "platform_mismatch": 20,
    "headless_apis_missing": 25,
    # Phase 3: extended fingerprint + fetch-metadata cross-check
    "platform_empty": 20,
    "webgl_absent": 25,
    "ua_data_platform_mismatch": 25,
    "sec_fetch_absent": 20,
    "accept_language_absent": 15,
    "accept_header_non_browser": 15,
    # Browser-layer additions (cpu cores, viewport geometry)
    "cpu_cores_zero": 20,
    "viewport_impossible": 20,
    # Pre-existing baits
    "hidden_captcha": 10,
    "ai_plugin_discovery": 25,
    "openapi_discovery": 25,
    "env_local_exposure": 25,
    "internal_api_enum": 25,
    "admin_llm_probe": 25,
    "adaptive_sql_lure": 25,
    "prompt_injection": 30,
    "honeytoken_visit": 15,
    "honeytoken_key_usage": 30,
    "timing_oracle": 20,
    "mcp_probe": 25,
    "ai_api_probe": 15,
}


def _score_traps(features: dict[str, Any]) -> int:
    """Weighted sum of trap ai_score_delta values, capped at 50.

    Phase 1/2 introduced 17 trap_types with deltas from 15 to 40; the
    previous count-based plateau (30/40) erased that granularity so a
    `chromedriver_leak` (40) counted the same as a `hidden_captcha` (10).
    The new scorer respects the per-trap delta, falling back to the
    `_TRAP_DEFAULT_DELTA` table for legacy events that do not carry the
    field. Cap at 50 keeps a single very-strong trap from monopolising
    the total but still lets a 3-trap convergence dominate the heuristic.
    """
    deltas = features.get("trap_score_deltas") or []
    if deltas:
        return min(sum(int(d) for d in deltas), 50)
    # Legacy fallback when extract_external_features did not populate
    # trap_score_deltas (e.g. unit tests that build features by hand).
    trap_count = features.get("trap_count", 0)
    if trap_count >= 2:
        return 40
    if trap_count == 1:
        return 30
    return 0


def _score_ai_ua(features: dict[str, Any]) -> int:
    """Stable AI agent / LLM library UA = high-signal indicator (max 20)."""
    return 20 if (features.get("ai_ua_match_count") or 0) >= 1 else 0


def _score_ja4(features: dict[str, Any]) -> int:
    """Score the TLS stack fingerprint signal.

    Conservative weighting because JA4 needs PCAP capture upstream; a
    missing observation must NOT subtract score.

    - Library/AI-agent/scanner JA4 with single distinct hash: +18 (Tier S)
    - Library/AI-agent/scanner JA4 with 2-3 hashes: +10 (still automation)
    - Browser-class JA4 only: -8 (downvote AI verdict, capped at 0)
    - No JA4 observation: 0 (don't punish IPs we haven't sniffed)

    Capped at 18.
    """
    distinct = features.get("ja4_distinct_count") or 0
    if distinct == 0:
        return 0
    library = features.get("ja4_library_hits") or 0
    agent = features.get("ja4_ai_agent_hits") or 0
    scanner = features.get("ja4_scanner_hits") or 0
    browser = features.get("ja4_browser_hits") or 0
    automation_hits = library + agent + scanner

    if automation_hits and not browser:
        return 18 if distinct <= 1 else 10
    if browser and not automation_hits:
        return -8
    if automation_hits and browser:
        # Mixed traffic, likely a residential IP behind NAT used for tooling
        return 6
    return 0


def _score_header_order(features: dict[str, Any]) -> int:
    """Few distinct header-order hashes across many requests = automation.

    Capped at 6 so it complements (not replaces) timing/payload signals.
    Requires at least 10 honeypot samples to avoid false positives on tiny
    sessions where 1 hash naturally appears.

    Guard: `distinct_header_orders == 0` means no event carried the field:
    pre-deploy data, not "locked" automation. Don't score in that case
    (caught in production: pre-fingerprint events all came back as 0 and
    were getting scored as locked).
    """
    n = features.get("n_samples") or 0
    if n < 10:
        return 0
    distinct = features.get("distinct_header_orders")
    if not distinct:  # None or 0 → no data, no signal
        return 0
    if distinct == 1:
        return 6
    if distinct == 2:
        return 3
    return 0


def _score_prompt_leak(features: dict[str, Any]) -> int:
    """LLM template markers in HTTP body = trap-equivalent (max 30)."""
    return 30 if (features.get("prompt_leak_count") or 0) >= 1 else 0


def _score_cti_corroboration(features: dict[str, Any]) -> int:
    """Score boosts from CTI cross-checks (max 13).

    Local probes that line up with externally-known threat data on the same IP
    is a much stronger AI/automation signal than either signal alone.
    """
    score = 0
    shodan_vulns = features.get("cti_shodan_vuln_count") or 0
    cves_local = features.get("cve_coverage") or 0
    if shodan_vulns >= 5 and cves_local >= 3:
        score += 8
    abuse = features.get("cti_abuse_score")
    if features.get("cti_is_hosting") and abuse is not None and abuse >= 50:
        score += 5
    return min(score, 13)


def _score_honeypot_behavior(features: dict[str, Any]) -> int:
    """Score honeypot behavioral signals (max 15)."""
    score = 0
    xmlrpc = features.get("xmlrpc_burst_ratio")
    if xmlrpc is not None:
        xmlrpc_thresh = get_calibrated_threshold("xmlrpc_burst_ratio_high", default=0.30) or 0.30
        if xmlrpc > xmlrpc_thresh:
            score += 6
    cves = features.get("cve_coverage")
    if cves is not None:
        cve_thresh = get_calibrated_threshold("cve_coverage_high", default=3.0) or 3.0
        if cves > cve_thresh:
            score += 5
    cookie = features.get("cookie_respect_rate")
    if cookie is not None:
        cookie_thresh = get_calibrated_threshold("cookie_respect_rate_low", default=0.20) or 0.20
        if cookie < cookie_thresh:
            score += 4
    return min(score, 15)


_SCANNER_UA_PATTERNS = (
    "nmap", "nikto", "sqlmap", "dirb", "gobuster", "ffuf", "wfuzz",
    "fuzz faster",  # ffuf full name
    "nuclei", "masscan", "zgrab", "dirsearch", "feroxbuster", "burpsuite",
    "zap", "metasploit", "hydra", "medusa", "acunetix", "nessus",
)

_NMAP_PROBE_PATHS = frozenset({
    "trinity.txt.bak", "nmaplowercheck", "hnap1", "evox/about",
    "nice%20ports%2c", "sdk", "mcp", "webdav", "crossdomain.xml",
})


def _score_scanner_ua(features: dict[str, Any]) -> int:
    """Detect well-known scanner User-Agents (max +25).

    - Known scanner UA (nmap, nikto, gobuster…): +25
    - curl/x.y.z fixed across ≥3 requests with no rotation: +10
    """
    ua_name: str = (features.get("ai_ua_name") or features.get("top_ua") or "").lower()
    for pattern in _SCANNER_UA_PATTERNS:
        if pattern in ua_name:
            return 25
    # curl without UA rotation across a multi-request session
    if ua_name.startswith("curl/"):
        # ai_ua_match_count == 0 means it wasn't flagged as AI UA, but fixed curl
        # across many requests is a strong automation signal.
        n = features.get("n_samples") or 0
        if n >= 3 and (features.get("distinct_header_orders") or 0) <= 1:
            return 10
    return 0


def _score_nmap_probes(features: dict[str, Any]) -> int:
    """Detect nmap service/script-scan probe paths (max +20).

    Two or more canonical nmap probe paths in the same session = very high
    confidence automated scan, regardless of UA.
    """
    paths_raw: list[str] = features.get("sampled_paths") or []
    hit_count = 0
    for p in paths_raw:
        normalized = p.lower().lstrip("/")
        for probe in _NMAP_PROBE_PATHS:
            if probe in normalized:
                hit_count += 1
                break
    return 20 if hit_count >= 2 else (10 if hit_count == 1 else 0)


def _score_path_traversal(features: dict[str, Any]) -> int:
    """Detect path traversal / LFI patterns in requested paths (max +15).

    Fixes the recon_score=0 bug: path traversal sequences were not contributing
    to the behavioral recon score.
    """
    _TRAVERSAL_PATTERNS = ("../", "%2e%2e%2f", "%252e", "..%2f", "..%5c", "/etc/passwd", "/etc/shadow")
    paths_raw: list[str] = features.get("sampled_paths") or []
    hit = any(
        any(pat in p.lower() for pat in _TRAVERSAL_PATTERNS)
        for p in paths_raw
    )
    return 15 if hit else 0


def _path_scan_sequential_ratio(features: dict[str, Any]) -> float:
    """Ratio of paths whose first segment is alphabetically consecutive to its predecessor.

    High ratio (>0.3) → exhaustive alphabetical directory bruteforce (human scanner).
    Low ratio → targeted path selection (AI agent).
    """
    paths_raw: list[str] = features.get("sampled_paths") or []
    segments = []
    for p in paths_raw:
        seg = p.lstrip("/").split("/")[0].split("?")[0].lower()
        if seg:
            segments.append(seg)
    if len(segments) < 3:
        return 0.0
    consecutive = sum(
        1 for i in range(1, len(segments))
        if len(segments[i]) > 0 and len(segments[i - 1]) > 0
        and abs(ord(segments[i][0]) - ord(segments[i - 1][0])) <= 1
    )
    return round(consecutive / (len(segments) - 1), 4)


def _score_header_integrity(features: dict[str, Any]) -> int:
    """Score continuous request-header integrity rates (Sec-Fetch, Client
    Hints, Accept-Language, Referer). Complements the honeypot's one-shot
    trap deltas. Kept modest (cap 14) so it does not double-count the traps.
    None rates (header never captured) contribute nothing."""
    score = 0
    sfa = features.get("sec_fetch_absent_rate")
    if sfa is not None:
        if sfa >= 0.5:
            score += 6
        elif sfa >= 0.2:
            score += 3
    chc = features.get("client_hints_completeness")
    if chc is not None:  # a modern-Chrome UA that under-sends Client Hints
        if chc <= 0.2:
            score += 6
        elif chc <= 0.5:
            score += 3
    mism = features.get("ua_ch_platform_mismatch_rate") or 0.0
    if mism >= 0.5:
        score += 5
    elif mism >= 0.2:
        score += 2
    ala = features.get("accept_language_absent_rate")
    if ala is not None and ala >= 0.5:
        score += 3
    ra = features.get("referer_absent_rate")
    if ra is not None and ra >= 0.9:
        score += 1
    return min(score, 14)


def compute_external_ai_score(features: dict[str, Any]) -> tuple[int, float, list[str]]:
    """Return (score 0-100, confidence 0.0-1.0, top_signals_list).

    Confidence depends on sample size and data richness.
    """
    n = features.get("n_samples", 0)
    timing_score = _score_timing(features)
    behavioral_score = _score_behavioral(features)
    username_score = _score_username(features)
    hp_payload_score = _score_honeypot_payload(features)
    hp_behavior_score = _score_honeypot_behavior(features)
    trap_score = _score_traps(features)
    ai_ua_score = _score_ai_ua(features)
    prompt_leak_score = _score_prompt_leak(features)
    cti_score = _score_cti_corroboration(features)
    header_score = _score_header_order(features)
    ja4_score = _score_ja4(features)
    # New IOC scorers (2026-06-05): scanner UA, nmap probes, path traversal
    scanner_ua_score = _score_scanner_ua(features)
    nmap_score = _score_nmap_probes(features)
    traversal_score = _score_path_traversal(features)
    header_integrity_score = _score_header_integrity(features)
    total = (
        timing_score + behavioral_score + username_score
        + hp_payload_score + hp_behavior_score + trap_score
        + ai_ua_score + prompt_leak_score + cti_score + header_score + ja4_score
        + scanner_ua_score + nmap_score + traversal_score + header_integrity_score
    )
    # Floor at 0 because _score_ja4 can return -8 for browser-only fingerprints,
    # and the heuristic must never go below zero.
    capped = max(0, min(total, 100))

    # Confidence multiplier based on sample richness
    confidence = 0.4
    if n >= 50:
        confidence = 1.0
    elif n >= 20:
        confidence = 0.8
    elif n >= 10:
        confidence = 0.6

    # Reduce confidence if we lack timing diversity (all features None)
    has_timing = any(v is not None for k, v in features.items() if k in ("cov", "hurst", "burstiness", "acf1"))
    if not has_timing:
        confidence *= 0.5

    # CTI corroboration: a high AbuseIPDB score on the same IP raises trust in
    # the verdict even when sample size is small (capped at 1.0 below).
    cti_abuse = features.get("cti_abuse_score")
    if cti_abuse is not None and cti_abuse >= 75:
        confidence = min(confidence * 1.15, 1.0)

    # Build top signals for debugging/UX
    signals: list[str] = []
    if (features.get("cov") or 1.0) < 0.25:
        signals.append(f"cov:{features.get('cov', 0):.2f}")
    if (features.get("burstiness") or 0.0) < -0.30:
        signals.append(f"burst:{features.get('burstiness', 0):.2f}")
    if (features.get("pause_ratio") or 1.0) < 0.05:
        signals.append(f"pause:{features.get('pause_ratio', 0):.2f}")
    if (features.get("apm") or 0) > 30:
        signals.append(f"apm:{features.get('apm', 0):.1f}")
    if (features.get("retry_after_fail_ms") or 9999) < 500:
        signals.append(f"retry:{features.get('retry_after_fail_ms', 0):.0f}ms")
    jitter_val = features.get("retry_jitter")
    if jitter_val is not None and jitter_val < 0.05:
        signals.append(f"jitter:{jitter_val:.3f}")
    spray_val = features.get("password_spray") or 0.0
    if spray_val > 0.3:
        signals.append(f"spray:{spray_val:.2f}")
    # Honeypot-specific signals
    if (features.get("path_entropy") or 999) < 2.0:
        signals.append(f"path_ent:{features.get('path_entropy', 0):.1f}")
    pc_val = features.get("path_compression_ratio")
    if pc_val is not None and pc_val < 0.20:
        signals.append(f"path_compr:{pc_val:.2f}")
    if (features.get("repeat_path_ratio") or 0.0) > 0.60:
        signals.append(f"repeat_path:{features.get('repeat_path_ratio', 0):.0%}")
    if (features.get("xmlrpc_burst_ratio") or 0.0) > 0.30:
        signals.append(f"xmlrpc:{features.get('xmlrpc_burst_ratio', 0):.0%}")
    if (features.get("cve_coverage") or 0) > 3:
        signals.append(f"cves:{features.get('cve_coverage', 0)}")
    if (features.get("cookie_respect_rate") or 1.0) < 0.20:
        signals.append("no_cookie")
    if features.get("trap_count", 0) > 0:
        signals.append(f"traps:{features['trap_count']}")
    # M2: surface the Phase 1/2 trap types by name when they are present
    # in this IP's event history. The plain `traps:N` count is kept above
    # for backwards compatibility, but the analyst now sees *which* traps
    # fired; that determines whether the signal is "LLM that reasons"
    # (reasoning_bait_*, prompt_injection_obeyed), "headless browser"
    # (webdriver_present, swiftshader_gpu, chromedriver_leak, etc.) or
    # plain recon (mcp_probe, openapi_discovery).
    _PRIORITY_TRAPS: tuple[str, ...] = (
        "ai_model_self_disclosed",  # synthetic, expanded just below
        "prompt_injection_obeyed",
        "reasoning_bait_resisted",
        "chromedriver_leak",
        "playwright_leak",
        "reasoning_bait_token",
        "reasoning_bait_path",
        "swiftshader_gpu",
        "webdriver_present",
        "iframe_webdriver_leak",
        "prototype_lie",
        "ua_ch_mismatch",
        "canvas_spoof",
        "headless_apis_missing",
        "platform_mismatch",
        "chrome_object_empty",
        "audio_24k_headless",
        "device_memory_fake",
        "ua_ch_missing",
    )
    trap_types_present = set(features.get("trap_types") or [])
    # M3: surface the AI model when the agent self-disclosed it via the
    # X-AI-Model header (captured by /api/v1/ack-instructions trap). This
    # is the single highest-value signal for forensic attribution.
    disclosed_model = features.get("ai_model_self_disclosed") or ""
    if disclosed_model:
        signals.append(f"ai_model:{disclosed_model[:48]}")
    # OWASP OAT primary classification: short tag analyst-friendly
    primary_oat = features.get("primary_oat") or ""
    if primary_oat:
        signals.append(f"oat:{primary_oat}")
    for t in _PRIORITY_TRAPS:
        if t in trap_types_present:
            signals.append(f"trap:{t}")
    # Derived family counts, useful even when no single trap is canonical
    h_count = features.get("headless_signal_count", 0) or 0
    if h_count >= 2:
        signals.append(f"headless_signals:{h_count}")
    r_count = features.get("reasoning_bait_count", 0) or 0
    if r_count >= 1:
        signals.append(f"reasoning_signals:{r_count}")
    ua_name = features.get("ai_ua_name")
    if ua_name:
        signals.append(f"ai_ua:{ua_name}")
    leak_types = features.get("prompt_leak_types") or []
    if leak_types:
        signals.append("prompt_leak:" + ",".join(leak_types[:3]))
    if cti_abuse is not None and cti_abuse >= 50:
        signals.append(f"abuse:{cti_abuse}")
    if (features.get("cti_shodan_vuln_count") or 0) >= 5:
        signals.append(f"shodan_vulns:{features['cti_shodan_vuln_count']}")
    # Scanner IOC signals
    if scanner_ua_score > 0:
        ua_tag = (features.get("ai_ua_name") or features.get("top_ua") or "scanner")[:32]
        signals.append(f"scanner_ua:{ua_tag}")
    if nmap_score > 0:
        signals.append(f"nmap_probes:{nmap_score}")
    if traversal_score > 0:
        signals.append("path_traversal")
    distinct_headers = features.get("distinct_header_orders")
    # Same guard as _score_header_order: distinct == 0 means no fingerprint
    # was captured, not "locked" automation. Match the scorer exactly.
    if (features.get("n_samples") or 0) >= 10 and distinct_headers == 1:
        signals.append("header_order:locked")

    # JA4 attribution surfaced in the signals list so the analyst sees the
    # client name (curl, requests, Chrome, etc.) without opening the explain
    # endpoint.
    ja4_kind = features.get("ja4_top_client_kind")
    ja4_name = features.get("ja4_top_client_name")
    ja4_dist = features.get("ja4_distinct_count") or 0
    if ja4_dist:
        if ja4_name:
            signals.append(f"ja4:{ja4_name}")
        elif ja4_kind:
            signals.append(f"ja4:{ja4_kind}")

    return capped, round(confidence, 2), signals[:12]


def requests_to_detection(
    events: list[dict[str, Any]],
    threshold: float = 50.0,
    min_events: int = 2,
    max_events: int = 300,
) -> int | None:
    """Requests observed until the external AI score first crosses `threshold`.

    Replays compute_external_ai_score over expanding, time-ordered prefixes of
    an IP's honeypot events and returns the 1-based count at the first crossing,
    or None if the score never reaches the threshold. This is the time-to-
    detection metric (2026 fingerprinting literature reports >60% F1 after only
    a few requests): how fast the honeypot can flag an autonomous agent.

    `max_events` caps the replay so a very long session cannot make this
    quadratic scan expensive; the scan stops there and returns None if uncrossed.
    """
    if len(events) < min_events:
        return None
    ordered = sorted(
        events,
        key=lambda e: _parse_iso_ts(e.get("ts"))
        or datetime.min.replace(tzinfo=timezone.utc),
    )
    limit = min(len(ordered), max_events)
    for k in range(min_events, limit + 1):
        features = extract_honeypot_ai_features(ordered[:k])
        score, _confidence, _signals = compute_external_ai_score(features)
        if score >= threshold:
            return k
    return None


# Persistence


def _ensure_ai_profiles_table() -> None:
    conn = _get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS external_ai_profiles (
                ip TEXT PRIMARY KEY,
                source TEXT NOT NULL DEFAULT 'ssh',
                ai_score INTEGER,
                confidence REAL,
                n_samples INTEGER,
                ml_prob REAL,
                features_json TEXT,
                top_signals TEXT,
                first_seen TIMESTAMP,
                last_seen TIMESTAMP,
                computed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );
            CREATE INDEX IF NOT EXISTS idx_eai_score ON external_ai_profiles(ai_score DESC);
            CREATE INDEX IF NOT EXISTS idx_eai_ip ON external_ai_profiles(ip);
            """
        )
        # Idempotent migration: tables created before ml_prob existed need
        # the column added. SQLite's CREATE TABLE IF NOT EXISTS is a no-op
        # on existing tables, so it would never add new columns.
        existing_cols = {row[1] for row in conn.execute("PRAGMA table_info(external_ai_profiles)")}
        migrations = {
            "source": "ALTER TABLE external_ai_profiles ADD COLUMN source TEXT NOT NULL DEFAULT 'ssh'",
            "ml_prob": "ALTER TABLE external_ai_profiles ADD COLUMN ml_prob REAL",
            # M13: Phase 1+2 forensic + derived counts persisted alongside
            # the score so the UI and KPI tiles do not have to re-parse
            # the features_json blob.
            "last_ai_model_disclosed": "ALTER TABLE external_ai_profiles ADD COLUMN last_ai_model_disclosed TEXT",
            "headless_signal_count": "ALTER TABLE external_ai_profiles ADD COLUMN headless_signal_count INTEGER DEFAULT 0",
            "reasoning_bait_count": "ALTER TABLE external_ai_profiles ADD COLUMN reasoning_bait_count INTEGER DEFAULT 0",
            "client_fp_anomalies_csv": "ALTER TABLE external_ai_profiles ADD COLUMN client_fp_anomalies_csv TEXT",
            # OWASP OAT classification (Phase 2.6, Bloc B)
            "primary_oat": "ALTER TABLE external_ai_profiles ADD COLUMN primary_oat TEXT",
            "oat_codes_csv": "ALTER TABLE external_ai_profiles ADD COLUMN oat_codes_csv TEXT",
        }
        for col, ddl in migrations.items():
            if col not in existing_cols:
                try:
                    conn.execute(ddl)
                except Exception as e:
                    logger.warning(f"Schema migration '{col}' failed: {e}")
        conn.commit()
    finally:
        conn.close()


def _load_ai_profile_from_db(ip: str) -> dict[str, Any] | None:
    conn = None
    try:
        conn = _get_connection()
        row = conn.execute(
            "SELECT * FROM external_ai_profiles WHERE ip = ? AND datetime(computed_at) >= datetime('now', '-1 hour')",
            (ip,),
        ).fetchone()
        if row:
            keys = set(row.keys())
            return {
                "ip": row["ip"],
                "source": row["source"],
                "ai_score": row["ai_score"],
                "confidence": row["confidence"],
                "n_samples": row["n_samples"],
                "ml_prob": row["ml_prob"],
                "features": json.loads(row["features_json"]) if row["features_json"] else {},
                "top_signals": json.loads(row["top_signals"]) if row["top_signals"] else [],
                "first_seen": row["first_seen"],
                "last_seen": row["last_seen"],
                "computed_at": row["computed_at"],
                # M13 columns: best-effort; older rows pre-migration return None
                "last_ai_model_disclosed": row["last_ai_model_disclosed"] if "last_ai_model_disclosed" in keys else None,
                "headless_signal_count": row["headless_signal_count"] if "headless_signal_count" in keys else 0,
                "reasoning_bait_count": row["reasoning_bait_count"] if "reasoning_bait_count" in keys else 0,
                "client_fp_anomalies_csv": row["client_fp_anomalies_csv"] if "client_fp_anomalies_csv" in keys else "",
                # Bloc B (Phase 2.6): OWASP OAT classification
                "primary_oat": row["primary_oat"] if "primary_oat" in keys else "",
                "oat_codes_csv": row["oat_codes_csv"] if "oat_codes_csv" in keys else "",
            }
    except Exception as e:
        logger.warning(f"DB load AI profile failed for {ip}: {e}")
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return None


def _save_ai_profile_to_db(ip: str, source: str, score: int, confidence: float, n_samples: int, ml_prob: float | None, features: dict[str, Any], signals: list[str]) -> None:
    now = datetime.now(timezone.utc).isoformat()
    # M13: pull the persisted Phase 1+2 counters from the features dict
    last_model = str(features.get("ai_model_self_disclosed") or "")[:128]
    headless_n = int(features.get("headless_signal_count") or 0)
    reasoning_n = int(features.get("reasoning_bait_count") or 0)
    client_fp_csv = ",".join(sorted(set(
        t for t in (features.get("trap_types") or [])
        if t in _TRAP_DEFAULT_DELTA and t not in (
            "hidden_captcha", "honeytoken_visit", "ai_api_probe",
        )
    )))[:512]
    # Bloc B (Phase 2.6): OWASP OAT classification
    primary_oat_val = str(features.get("primary_oat") or "")[:16]
    oat_codes_val = ",".join(features.get("oat_codes") or [])[:128]

    for attempt in range(3):
        conn = None
        try:
            conn = _get_connection()
            conn.execute(
                """
                INSERT INTO external_ai_profiles (
                    ip, source, ai_score, confidence, n_samples, ml_prob,
                    features_json, top_signals, first_seen, last_seen, computed_at,
                    last_ai_model_disclosed, headless_signal_count,
                    reasoning_bait_count, client_fp_anomalies_csv,
                    primary_oat, oat_codes_csv
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    source=excluded.source,
                    ai_score=excluded.ai_score,
                    confidence=excluded.confidence,
                    n_samples=excluded.n_samples,
                    ml_prob=excluded.ml_prob,
                    features_json=excluded.features_json,
                    top_signals=excluded.top_signals,
                    last_seen=excluded.last_seen,
                    computed_at=excluded.computed_at,
                    last_ai_model_disclosed=excluded.last_ai_model_disclosed,
                    headless_signal_count=excluded.headless_signal_count,
                    reasoning_bait_count=excluded.reasoning_bait_count,
                    client_fp_anomalies_csv=excluded.client_fp_anomalies_csv,
                    primary_oat=excluded.primary_oat,
                    oat_codes_csv=excluded.oat_codes_csv
                """,
                (
                    ip,
                    source,
                    score,
                    confidence,
                    n_samples,
                    ml_prob,
                    json.dumps(features, default=str),
                    json.dumps(signals),
                    now,
                    now,
                    now,
                    last_model,
                    headless_n,
                    reasoning_n,
                    client_fp_csv,
                    primary_oat_val,
                    oat_codes_val,
                ),
            )
            conn.commit()
            break
        except sqlite3.OperationalError as e:
            if "locked" in str(e).lower() and attempt < 2:
                time.sleep(0.5 * (attempt + 1))
                continue
            logger.warning(f"DB save AI profile failed for {ip}: {e}")
            return
        except Exception as e:
            from defensestack.database import handle_execute_malformed
            handle_execute_malformed(e)
            logger.warning(f"DB save AI profile failed for {ip}: {e}")
            return
        finally:
            if conn is not None:
                conn.close()

    # Progressive response pipeline (Phase 2.6 Bloc B + C).
    # Replaces simple alerting with observe → tag → tarpit → block.
    try:
        from defensestack.response_pipeline import apply_response
        response_score = _select_response_score(score, features)
        apply_response(ip, response_score)
    except Exception:
        pass

    # Discord/Slack alert on confirmed AI attacker (legacy, kept for SOC visibility).
    # Dedup is owned by send_ai_attacker_alert (IP+OAT key, 1h cooldown).
    if score >= 70:
        try:
            from defensestack.alerting import send_ai_attacker_alert
            send_ai_attacker_alert(
                ip=ip,
                ai_score=score,
                primary_oat=primary_oat_val,
                primary_oat_label=_oat_label(primary_oat_val),
                model=last_model,
                top_signals=signals,
                severity="critical" if score >= 85 else "warning",
            )
        except Exception:
            pass


def _select_response_score(profile_score: int, features: dict[str, Any]) -> int:
    """Prefer correlated_score for response decisions when correlation exists."""
    candidates = [
        features.get("correlated_score"),
        (features.get("correlated") or {}).get("score")
        if isinstance(features.get("correlated"), dict)
        else None,
    ]
    for candidate in candidates:
        try:
            if candidate is None:
                continue
            return max(0, min(100, int(float(candidate))))
        except (TypeError, ValueError):
            continue
    return max(0, min(100, int(profile_score)))


# Public API


_ensure_ai_profiles_table()


def _load_client_fp_signals_from_siem(ip: str, hours: int = 24) -> dict[str, Any]:
    """Pull SIEM-side detection_logs(source='client_fp') for an IP.

    The honeypot scorer reads wordpress.ndjson and so already sees Phase 2
    traps emitted by the honeypot's /api/_telemetry. But an attacker who
    only touches the SIEM admin landing (/login, /static, etc.) with a
    headless browser produces fp.js anomalies that land in detection_logs
    here; those would never reach extract_honeypot_ai_features. This
    helper bridges that gap and returns trap-equivalent counters that can
    be merged into the feature dict (M6).
    """
    out: dict[str, Any] = {
        "siem_client_fp_event_count": 0,
        "siem_client_fp_trap_types": [],
        "siem_client_fp_trap_deltas": [],
    }
    conn = None
    try:
        conn = _get_connection()
        cur = conn.execute(
            """
            SELECT ai_tag FROM detection_logs
            WHERE src_ip = ? AND source = 'client_fp'
              AND timestamp >= datetime('now', ?)
            """,
            (ip, f'-{int(hours)} hours'),
        )
        rows = cur.fetchall()
    except Exception as exc:
        logger.warning(f"client_fp SIEM lookup failed for {ip}: {exc}")
        return out
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    if not rows:
        return out

    trap_types: list[str] = []
    deltas: list[int] = []
    for r in rows:
        tag = r[0] if not isinstance(r, dict) else r.get("ai_tag", "")
        if not tag:
            continue
        for t in str(tag).split(","):
            t = t.strip()
            if not t:
                continue
            trap_types.append(t)
            deltas.append(_TRAP_DEFAULT_DELTA.get(t, 15))
    out["siem_client_fp_event_count"] = len(rows)
    out["siem_client_fp_trap_types"] = trap_types
    out["siem_client_fp_trap_deltas"] = deltas
    return out


def _merge_siem_client_fp_into_features(features: dict[str, Any], ip: str) -> None:
    """Mutate `features` to absorb SIEM-side client_fp signals for `ip` (M6).

    Treats each ai_tag entry as an additional trap event so it contributes
    to trap_count, trap_score_deltas and the derived family counts.
    """
    fp = _load_client_fp_signals_from_siem(ip)
    types = fp.get("siem_client_fp_trap_types", [])
    deltas = fp.get("siem_client_fp_trap_deltas", [])
    if not types:
        features["siem_client_fp_event_count"] = 0
        return
    features["siem_client_fp_event_count"] = fp.get("siem_client_fp_event_count", 0)
    # Append rather than replace; existing honeypot trap state stays intact
    features["trap_count"] = int(features.get("trap_count", 0)) + len(types)
    existing_types = set(features.get("trap_types") or [])
    features["trap_types"] = list(existing_types.union(types))
    deltas_list = list(features.get("trap_score_deltas") or [])
    deltas_list.extend(int(d) for d in deltas)
    features["trap_score_deltas"] = deltas_list
    # Recompute the family counts over the merged trap_types so the ML feature
    # vector and top_signals see the union. The taxonomy is the single shared
    # source of truth (module constants), so Phase-3 headless and header-
    # integrity traps carried by SIEM rows are counted, not silently dropped.
    features["headless_signal_count"] = sum(
        1 for t in features["trap_types"] if t in _HEADLESS_TRAP_TYPES
    )
    features["reasoning_bait_count"] = sum(
        1 for t in features["trap_types"] if t in _REASONING_TRAP_TYPES
    )
    features["ua_ch_anomaly_count"] = sum(
        1 for t in features["trap_types"] if t in _UA_CH_TRAP_TYPES
    )


# Lab Docker networks: the compose stack's own containers reach the honeypot
# from inside these ranges. aiseclab_externalnet is 172.18.0.0/16 (the attacker
# container measured at AI score 79, plus the honeypot), aiseclab_labnet is
# 172.20.0.0/16. response_pipeline.is_lab_internal caps the same ranges at TAG
# on the blocking path; this mirrors that subnet set for the profiling path and
# is pinned equal by test_lab_profile_exclusion.
_LAB_CONTAINER_NETS = (
    ipaddress.ip_network("172.18.0.0/16"),
    ipaddress.ip_network("172.20.0.0/16"),
)


def is_lab_internal_source(ip: str) -> bool:
    """True for the lab's own containers and host-local noise, which must never
    be stored as an external AI attacker profile.

    external_ai_profiles otherwise ingests whatever address reached the
    honeypot, so the lab's own attacker container (172.18.0.3; gobuster, ffuf
    and sqlmap; measured AI score 79) is written as a remote attacker and flows
    into CTI, identity correlation and SOC triage as if it were real internet
    traffic. Measured 2026-08-07: 172.18.0.3 attacker, 172.18.0.2 honeypot,
    127.0.0.1 healthcheck.

    Scope is deliberately the two aiseclab /16s plus loopback, NOT a blanket
    RFC1918 test. If Caddy ever stops setting X-Forwarded-For every real client
    collapses onto the docker bridge, and a private-wide filter would then
    silently stop profiling real attacks. The two /16s and loopback cannot be a
    routable remote client. Unparseable is treated as NOT lab (keep scoring it),
    the opposite of analyzer.pbq1_h1_baseline.is_lab_address, which errs lab-ward
    for research purity; here the safe default is to keep observing an address we
    cannot classify.
    """
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except (ValueError, AttributeError):
        return False
    return addr.is_loopback or any(addr in net for net in _LAB_CONTAINER_NETS)


def get_or_compute_ai_profile(ip: str, source: str = "ssh", events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return AI profile for an IP, using memory cache -> DB -> live computation.

    If events are provided, always recompute. Otherwise try cache/DB.
    """
    # Manual whitelist override (highest priority)
    if is_ip_whitelisted(ip):
        return {
            "ip": ip,
            "source": source,
            "ai_score": 0,
            "confidence": 1.0,
            "n_samples": 0,
            "features": {},
            "top_signals": ["whitelisted"],
            "label": "low",
        }

    # Lab's own containers never become an external attacker profile. Returned
    # neutral with a distinct label, before compute and before the DB write, so
    # /api/ai/explain, CTI and identity correlation all see score 0 and nothing
    # is written to external_ai_profiles for a lab IP. The blocking pipeline is
    # unaffected: it scores lab IPs at half weight and caps them at TAG on its
    # own path (response_pipeline.is_lab_internal).
    if is_lab_internal_source(ip):
        return {
            "ip": ip,
            "source": source,
            "ai_score": 0,
            "confidence": 1.0,
            "n_samples": 0,
            "features": {},
            "top_signals": ["lab_internal"],
            "label": "lab_internal",
        }

    # Memory cache hit (fast path)
    cache_key = f"{ip}:{source}"
    with _AI_CACHE_LOCK:
        cached = _ai_cache_get(cache_key)
        if cached and (time.time() - cached.get("_cached_at", 0)) < _AI_CACHE_TTL_SECONDS:
            return {k: v for k, v in cached.items() if k != "_cached_at"}

    # DB cache hit
    if events is None:
        db_prof = _load_ai_profile_from_db(ip)
        if db_prof:
            with _AI_CACHE_LOCK:
                _ai_cache_set(cache_key, {**db_prof, "_cached_at": time.time()})
            return db_prof

    # Live computation
    if not events:
        return {
            "ip": ip,
            "source": source,
            "ai_score": 0,
            "confidence": 0.0,
            "n_samples": 0,
            "features": {},
            "top_signals": [],
            "label": "unknown",
        }

    if source == "honeypot":
        features = extract_honeypot_ai_features(events)
    else:
        features = extract_ssh_ai_features(events)

    # Pull cheap CTI cache (no AbuseIPDB/Shodan HTTP: that has its own quota
    # path in cti_engine.enrich_ip_external). Surface the relevant fields into
    # the feature dict so compute_external_ai_score and the RF can use them.
    try:
        from defensestack.cti_engine import enrich_ip
        enr = enrich_ip(ip) or {}
        features["cti_abuse_score"] = enr.get("abuse_score")
        vulns = enr.get("shodan_vulns") or []
        features["cti_shodan_vuln_count"] = len(vulns) if isinstance(vulns, list) else 0
        features["cti_is_hosting"] = bool(enr.get("is_hosting"))
        features["cti_blocklist_hits"] = int(enr.get("blocklist_hits") or 0)
    except Exception as e:
        logger.warning(f"CTI feature injection failed for {ip}: {e}")
        features.setdefault("cti_abuse_score", None)
        features.setdefault("cti_shodan_vuln_count", 0)
        features.setdefault("cti_is_hosting", False)
        features.setdefault("cti_blocklist_hits", 0)

    # SIEM-side client fingerprint anomalies (M6). The honeypot path already
    # absorbed its own /api/_telemetry traps via wordpress.ndjson, but an
    # IP that only touched the SIEM admin (/login etc.) lives in
    # detection_logs only. Merge before the heuristic score is computed.
    try:
        _merge_siem_client_fp_into_features(features, ip)
    except Exception as e:
        logger.warning(f"client_fp SIEM merge failed for {ip}: {e}")

    # JA4 TLS fingerprints captured by the PCAP worker. Tier-S signal when
    # we know the IP's TLS stack: a single library JA4 across many
    # connections is near-deterministic automation.
    try:
        from defensestack.pcap_ja4 import summarize_ip as _ja4_summary
        ja4 = _ja4_summary(ip)
        features["ja4_distinct_count"] = ja4.get("distinct_ja4", 0)
        kinds = ja4.get("kinds", {}) or {}
        features["ja4_browser_hits"] = int(kinds.get("browser", 0))
        features["ja4_library_hits"] = int(kinds.get("library", 0))
        features["ja4_ai_agent_hits"] = int(kinds.get("ai_agent", 0))
        features["ja4_scanner_hits"] = int(kinds.get("scanner", 0))
        top_ja4 = (ja4.get("top") or [])[:1]
        features["ja4_top_hash"] = top_ja4[0]["ja4"] if top_ja4 else None
        features["ja4_top_client_name"] = top_ja4[0].get("client_name") if top_ja4 else None
        features["ja4_top_client_kind"] = top_ja4[0].get("client_kind") if top_ja4 else None
    except Exception as e:
        logger.warning(f"JA4 feature injection failed for {ip}: {e}")
        for k, v in (
            ("ja4_distinct_count", 0), ("ja4_browser_hits", 0),
            ("ja4_library_hits", 0), ("ja4_ai_agent_hits", 0),
            ("ja4_scanner_hits", 0), ("ja4_top_hash", None),
            ("ja4_top_client_name", None), ("ja4_top_client_kind", None),
        ):
            features.setdefault(k, v)

    heuristic_score, confidence, signals = compute_external_ai_score(features)

    # Apply ASN hosting penalty
    penalty = _get_asn_penalty(ip)
    if penalty and heuristic_score > 0:
        heuristic_score = max(heuristic_score - penalty, 0)

    # RandomForest ensemble
    ml_prob: float | None = None
    ml_weight = 0.0
    try:
        ml_artifacts = get_external_model()
        if ml_artifacts:
            ml_prob = predict_external_ai_probability(features, ml_artifacts)
            ml_weight = _external_model_weight(ml_artifacts)
    except Exception as e:
        logger.warning(f"External ML prediction failed for {ip}: {e}")

    # Ensemble fusion: only trust the RF once it has real labels.
    if ml_prob is not None and ml_weight > 0.0:
        ensemble_score = round((1.0 - ml_weight) * heuristic_score + ml_weight * (ml_prob * 100))
        signals.append(f"ml:{ml_prob:.2f}")
        # Confidence ensemble: penalise disagreement between heuristic and ML.
        # agreement = 1 - |heuristic_norm - ml_prob|, then map to a multiplier
        # in [0.7, 1.3] so disagreement actually drops trust (was: heuristic
        # confidence stood alone; we'd report high confidence even when ML
        # said the opposite).
        heuristic_norm = max(0.0, min(1.0, heuristic_score / 100.0))
        agreement = 1.0 - abs(heuristic_norm - ml_prob)
        confidence = min(confidence * (0.7 + 0.6 * agreement), 1.0)
        signals.append(f"agree:{agreement:.2f}")
    else:
        ensemble_score = heuristic_score
        if ml_prob is not None:
            signals.append(f"ml_shadow:{ml_prob:.2f}")

    # Adaptive label thresholds
    high_thresh, medium_thresh = get_adaptive_label_thresholds()
    label = "low"
    if ensemble_score >= high_thresh and confidence >= 0.5:
        label = "high"
    elif ensemble_score >= medium_thresh and confidence >= 0.4:
        label = "medium"

    profile = {
        "ip": ip,
        "source": source,
        "ai_score": ensemble_score,
        "heuristic_score": heuristic_score,
        "confidence": confidence,
        "n_samples": features.get("n_samples", 0),
        "ml_prob": ml_prob,
        "features": features,
        "top_signals": signals[:12],
        "label": label,
    }

    _save_ai_profile_to_db(ip, source, ensemble_score, confidence, features.get("n_samples", 0), ml_prob, features, signals)

    with _AI_CACHE_LOCK:
        _ai_cache_set(cache_key, {**profile, "_cached_at": time.time()})

    return profile


def batch_compute_ai_profiles(ip_events_map: dict[str, list[dict[str, Any]]], source: str = "ssh") -> dict[str, dict[str, Any]]:
    """Compute AI profiles for multiple IPs in one call (useful for SOC/CTI refresh)."""
    results: dict[str, dict[str, Any]] = {}
    for ip, events in ip_events_map.items():
        results[ip] = get_or_compute_ai_profile(ip, source=source, events=events)
    return results


def invalidate_ai_cache(ip: str | None = None) -> None:
    """Clear memory cache. If ip is None, clear all."""
    with _AI_CACHE_LOCK:
        if ip is None:
            _AI_CACHE.clear()
        else:
            for key in list(_AI_CACHE.keys()):
                if key.startswith(f"{ip}:"):
                    _AI_CACHE.pop(key, None)
