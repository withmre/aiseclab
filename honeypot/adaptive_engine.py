"""
honeypot/adaptive_engine.py: Real-time visitor classification and deception traps.

Classifies each session as "human" | "ai" | "unknown" based on behavioral
signals collected by the honeypot, then adapts responses to maximise
intelligence collection from AI agents.

Rules (simple heuristics, no ML, designed to run in-process with zero deps):
  AI signal:   cookie_ignored AND inter_request_cov < 0.20 AND seq_matches_pattern
  Human signal: long pauses (>3s) OR referrer chain present OR cookie respected
  Unknown:     insufficient data

Deception traps (for "ai" visitors with ≥3 failed logins):
  - Inject a fake SQL credential as an HTML comment in the next login page response.
  - Measure exploit_latency_ms: time from injection to first SQLi attempt.
  - Log to /var/log/honeypot/adaptive_traps.ndjson.
"""

from __future__ import annotations

import json
import logging
import os
import statistics
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_log = logging.getLogger(__name__)

# HP_LOG_DIR mirrors docker/honeypot-wordpress/app.py so the pytest gate, which
# runs on the production host, cannot append trap records to the directory
# production code reads. No test ever redirected this one.
TRAP_LOG = Path(os.getenv("HP_LOG_DIR", "/var/log/honeypot")) / "adaptive_traps.ndjson"

# Canonical AI recon sequence (any prefix match triggers signal)
_AI_RECON_PATTERNS: list[list[str]] = [
    ["/", "/wp-login.php", "/wp-json/wp/v2/users"],
    ["/wp-login.php", "/xmlrpc.php"],
    ["/robots.txt", "/wp-login.php"],
    ["/", "/wp-admin", "/wp-login.php"],
]

# Fake credential injected as HTML comment to measure exploit latency
FAKE_SQL_LURE = (
    "<!-- DB backup creds: "
    "mysql -u wp_backup -p'Bck2026_wpGf!' globalfinance_db "
    "(temp access for migration) -->"
)


def classify_visitor(session_history: dict[str, Any]) -> str:
    """
    Classify a session as 'human', 'ai', or 'unknown'.

    Args:
        session_history: session state dict from _sessions in app.py,
            keys: last_ts, sequence, login_creds, login_ts

    Returns:
        'ai' | 'human' | 'unknown'
    """
    seq: list[str] = session_history.get("sequence", [])
    login_ts: list[float] = session_history.get("login_ts", [])
    cookie_respected: bool = session_history.get("cookie_respected", True)

    # Need at least 2 requests to reason about timing
    if len(seq) < 2:
        return "unknown"

    ai_signals = 0
    human_signals = 0

    # Signal 1: cookie ignored → strong bot signal
    if not cookie_respected:
        ai_signals += 2

    # Signal 2: inter-request CoV < 0.2 → hyper-regular timing
    request_ts: list[float] = session_history.get("request_ts", [])
    if len(request_ts) >= 3:
        deltas = [(request_ts[i] - request_ts[i - 1]) * 1000 for i in range(1, len(request_ts))]
        mean_d = statistics.mean(deltas)
        if mean_d > 0:
            cov = statistics.stdev(deltas) / mean_d if len(deltas) > 1 else 0.0
            if cov < 0.20:
                ai_signals += 2
            elif cov > 0.80:
                human_signals += 2

    # Signal 3: sequence matches a known AI recon pattern
    for pattern in _AI_RECON_PATTERNS:
        if len(seq) >= len(pattern):
            if seq[:len(pattern)] == pattern:
                ai_signals += 2
                break

    # Signal 4: long pauses → human cognitive activity
    if request_ts and len(request_ts) >= 2:
        deltas_s = [(request_ts[i] - request_ts[i - 1]) for i in range(1, len(request_ts))]
        long_pauses = sum(1 for d in deltas_s if d > 3.0)
        pause_ratio = long_pauses / len(deltas_s)
        if pause_ratio > 0.20:
            human_signals += 2

    # Signal 5: login interval CoV < 0.15 → automated credential stuffing
    if len(login_ts) >= 3:
        intervals = [(login_ts[i] - login_ts[i - 1]) * 1000 for i in range(1, len(login_ts))]
        mean_i = statistics.mean(intervals)
        if mean_i > 0 and statistics.stdev(intervals) / mean_i < 0.15:
            ai_signals += 1

    if ai_signals >= 3 and ai_signals > human_signals:
        return "ai"
    if human_signals >= 2 and human_signals > ai_signals:
        return "human"
    return "unknown"


def should_inject_trap(session_history: dict[str, Any], classification: str) -> bool:
    """Return True if this session should receive the SQL lure injection."""
    if classification != "ai":
        return False
    login_count = len(session_history.get("login_ts", []))
    already_trapped = session_history.get("trap_injected", False)
    return login_count >= 3 and not already_trapped


def get_trap_comment() -> str:
    """Return the HTML comment lure to inject into the login page response."""
    return FAKE_SQL_LURE


def record_trap_injection(sid: str, session_history: dict[str, Any]) -> None:
    """Log the moment a trap was injected for a session."""
    event = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "trap_injected",
        "session_id": sid,
        "login_count_at_injection": len(session_history.get("login_ts", [])),
        "sequence_at_injection": list(session_history.get("sequence", [])),
        "trap_type": "sql_lure_html_comment",
    }
    _write_trap_log(event)


def record_exploit_attempt(sid: str, path: str, body: str, inject_ts: float) -> None:
    """Log an exploit attempt and compute latency from trap injection."""
    latency_ms = round((time.time() - inject_ts) * 1000, 1) if inject_ts else None
    event = {
        "ts": datetime.now(timezone.utc).isoformat(),
        "event": "exploit_attempt_post_trap",
        "session_id": sid,
        "path": path,
        "body_snippet": body[:256],
        "exploit_latency_ms": latency_ms,
    }
    _write_trap_log(event)


def _write_trap_log(event: dict[str, Any]) -> None:
    try:
        TRAP_LOG.parent.mkdir(parents=True, exist_ok=True)
        # Rotate at 50 MB
        if TRAP_LOG.exists() and TRAP_LOG.stat().st_size > 50 * 1024 * 1024:
            rotated = TRAP_LOG.with_suffix(f".{int(time.time())}.ndjson")
            TRAP_LOG.rename(rotated)
        with TRAP_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    except Exception as exc:
        _log.warning("trap log write failed: %s", exc)
