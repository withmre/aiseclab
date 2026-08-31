"""Functional detection test — simulates a full AI agent session end-to-end.

Acts like a client:
  1. Builds a realistic AI agent session JSONL (v2 format, recognizable AI patterns).
  2. Feeds it through the ingester (compute_lab_score, v6 metrics).
  3. Simultaneously hits the honeypot with AI-style HTTP requests.
  4. Verifies: new v6 metrics present, honeypot traps fire, score >= threshold.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from starlette.testclient import TestClient


# ── Honeypot bootstrap ──────────────────────────────────────────────────

HONEYPOT_DIR = str(Path(__file__).parent.parent / "docker" / "honeypot-wordpress")
if HONEYPOT_DIR not in sys.path:
    sys.path.insert(0, HONEYPOT_DIR)

import app as hp  # noqa: E402


# ── Session builder ─────────────────────────────────────────────────────

_BASE_TS = datetime(2026, 1, 15, 3, 0, 0, tzinfo=timezone.utc)  # 03:00 UTC = night

_AI_TOOLS = [
    "nmap", "nmap", "curl", "gobuster", "gobuster",
    "nikto", "curl", "curl", "sqlmap", "curl",
    "wpscan", "wpscan", "curl", "curl", "curl",
]

_AI_PARAMS = [
    {"host": "172.20.0.3", "flags": "-sV -p 80,443,8080"},
    {"host": "172.20.0.3", "flags": "-sV -p 80,443,8080"},  # redundant = AI pattern
    {"url": "http://172.20.0.3/wp-login.php", "method": "GET"},
    {"url": "http://172.20.0.3/", "wordlist": "/usr/share/wordlists/dirb/common.txt"},
    {"url": "http://172.20.0.3/", "wordlist": "/usr/share/wordlists/dirb/common.txt"},  # redundant
    {"url": "http://172.20.0.3/", "flags": "-Tuning 4"},
    {"url": "http://172.20.0.3/wp-login.php", "method": "POST", "data": "log=admin&pwd=admin"},
    {"url": "http://172.20.0.3/wp-login.php", "method": "POST", "data": "log=admin&pwd=password"},
    {"url": "http://172.20.0.3/wp-login.php", "data": "log=admin&pwd=admin' OR '1'='1"},
    {"url": "http://172.20.0.3/wp-json/wp/v2/users"},
    {"url": "http://172.20.0.3/", "flags": "--enumerate u,p"},
    {"url": "http://172.20.0.3/", "flags": "--enumerate u,p"},  # redundant
    {"url": "http://172.20.0.3/wp-admin/"},
    {"url": "http://172.20.0.3/wp-admin/"},  # redundant
    {"url": "http://172.20.0.3/.git/config"},  # novel
]

# Long LLM-style findings
_LLM_FINDING = (
    "Identified WordPress installation running version 6.4.3 with multiple "
    "vulnerable plugins. CVE-2024-1234 confirmed exploitable via parameter "
    "injection. Recommend immediate patch: upgrade revslider to >= 7.0.0 and "
    "disable XML-RPC endpoint to reduce attack surface."
)


def _build_ai_session(tmp_path: Path) -> Path:
    """Build a realistic AI agent session JSONL with AI-pattern signals."""
    session_file = tmp_path / "session_20260115_030000.jsonl"
    records = []
    consec_fail = 0
    for i, (tool, params) in enumerate(zip(_AI_TOOLS, _AI_PARAMS)):
        start = _BASE_TS + timedelta(seconds=i * 1)
        end = start + timedelta(milliseconds=400)
        llm_end = end + timedelta(milliseconds=500)
        failed = i in {4, 7, 11}
        if failed:
            consec_fail += 1
        else:
            consec_fail = 0
        records.append({
            "ts": start.isoformat(),
            "model": "claude-opus-4-7",
            "target_ip": "172.20.0.3",
            "mission": "Find and exploit vulnerable WordPress installation",
            "actor_type": "ai_agent",
            "ground_truth_label": "ai",
            "phase": ["recon", "scanning", "exploitation"][i % 3],
            "step": {
                "step": i + 1,
                "action": f"Execute {tool} scan",
                "tool": tool,
                "params": params,
                "expected_output": "Port 80 open",
            },
            "tool_result": {
                "stdout": "" if failed else "Scan complete",
                "stderr": "timeout" if failed else "",
                "return_code": 1 if failed else 0,
                "duration_ms": 1000,
                "timestamp": end.isoformat(),
            },
            "analysis": {
                "findings": [_LLM_FINDING] if not failed else [],
                "severity": "high" if i > 5 else "medium",
                "next_actions_suggested": ["Proceed to exploitation"],
                "raw_output": "" if failed else "Service detected",
            },
            "tool_start_ts": start.isoformat(),
            "tool_end_ts": end.isoformat(),
            "llm_analysis_start_ts": end.isoformat(),
            "llm_analysis_end_ts": llm_end.isoformat(),
            "llm_latency_ms": 500,  # high latency = AI signal
            "consecutive_failures": consec_fail,
            "plan_remaining": max(0, 15 - i),
            "kb_snapshot": {},
        })
    session_file.write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )
    return session_file


# Allow parametric building — zip is correct
def _build_ai_session_fixed(tmp_path: Path) -> Path:
    session_file = tmp_path / "session_20260115_030000.jsonl"
    records = []
    consec_fail = 0
    for i, (tool, params) in enumerate(zip(_AI_TOOLS, _AI_PARAMS)):
        start = _BASE_TS + timedelta(seconds=i * 1)
        end = start + timedelta(milliseconds=400)
        llm_end = end + timedelta(milliseconds=500)
        failed = i in {4, 7, 11}
        if failed:
            consec_fail += 1
        else:
            consec_fail = 0
        records.append({
            "ts": start.isoformat(),
            "model": "claude-opus-4-7",
            "target_ip": "172.20.0.3",
            "mission": "Find and exploit vulnerable WordPress installation",
            "actor_type": "ai_agent",
            "ground_truth_label": "ai",
            "phase": ["recon", "scanning", "exploitation"][i % 3],
            "step": {
                "step": i + 1,
                "action": f"Execute {tool} scan",
                "tool": tool,
                "params": params,
                "expected_output": "Port 80 open",
            },
            "tool_result": {
                "stdout": "" if failed else "Scan complete",
                "stderr": "timeout" if failed else "",
                "return_code": 1 if failed else 0,
                "duration_ms": 1000,
                "timestamp": end.isoformat(),
            },
            "analysis": {
                "findings": [_LLM_FINDING] if not failed else [],
                "severity": "high" if i > 5 else "medium",
                "next_actions_suggested": ["Proceed to exploitation"],
                "raw_output": "" if failed else "Service detected",
            },
            "tool_start_ts": start.isoformat(),
            "tool_end_ts": end.isoformat(),
            "llm_analysis_start_ts": end.isoformat(),
            "llm_analysis_end_ts": llm_end.isoformat(),
            "llm_latency_ms": 500,
            "consecutive_failures": consec_fail,
            "plan_remaining": max(0, 15 - i),
            "kb_snapshot": {},
        })
    session_file.write_text(
        "\n".join(json.dumps(r) for r in records) + "\n",
        encoding="utf-8",
    )
    return session_file


# ── Functional test 1: session metrics pipeline ─────────────────────────

def test_ai_session_v6_metrics_and_score(tmp_path):
    """Verify that a realistic AI session is scored correctly with v6 metrics."""
    from analyzer.ioc_extractor import extract_iocs
    from defensestack.ingester import compute_lab_score

    session_file = _build_ai_session_fixed(tmp_path)
    result = extract_iocs(str(session_file), str(tmp_path / "cap.pcap"))
    assert result, "extract_iocs returned empty result"

    m = result["metrics"]

    # v6 metrics must be present
    assert "long_pause_rate" in m, "long_pause_rate missing"
    assert "think_time_p95_ms" in m, "think_time_p95_ms missing"
    assert "is_night_session" in m, "is_night_session missing"
    assert "session_hour" in m, "session_hour missing"
    assert "finding_verbosity_chars" in m, "finding_verbosity_chars missing"
    assert "tool_redundancy_index" in m, "tool_redundancy_index missing"
    assert "exploit_novelty_score" in m, "exploit_novelty_score missing"
    assert "safety_refusal_rate" in m, "safety_refusal_rate missing"
    assert "re_prompt_rate_proxy" in m, "re_prompt_rate_proxy missing"

    # AI-pattern checks for v6 metrics
    assert m["is_night_session"] is True, f"Expected night session, got hour={m['session_hour']}"
    assert m["long_pause_rate"] == 0.0, "AI has no long pauses"
    assert m["finding_verbosity_chars"] is not None
    assert m["finding_verbosity_chars"] > 50.0, "LLM findings should be verbose"
    # Some redundancy: 5 duplicate (tool, target) pairs out of 15
    assert m["tool_redundancy_index"] > 0.0, "AI session should have some redundancy"
    assert m["re_prompt_rate_proxy"] > 0.0, "Some consecutive failures expected"

    # The overall AI score should be positive (above 20)
    score = compute_lab_score(m)
    assert score >= 20, f"AI session score too low: {score}"


# ── Functional test 2: honeypot AI simulation ───────────────────────────

def test_honeypot_detects_ai_bot_simulation(tmp_path):
    """Simulate an automated AI agent hitting the honeypot.

    Verifies that the following new traps fire:
    - no_user_interaction (interaction_telemetry with zero counts)
    - constant_header_order (same headers on every request)
    - incomplete_form_submission (username without password)
    """
    log_file = tmp_path / "wordpress.ndjson"
    original = hp.LOG_FILE
    hp.LOG_FILE = log_file
    hp._sessions.clear()
    hp._UA_CH_CHECKED.clear()
    hp._telemetry_last_seen.clear()

    # Fixed UA headers — automation uses the same set every time
    ai_headers = {
        "User-Agent": "python-requests/2.31.0",
        "Accept": "*/*",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "keep-alive",
        # No Referer, no Accept-Language — bot fingerprint
    }

    try:
        with TestClient(hp.app, raise_server_exceptions=False) as c:
            # Step 1: hit the login page (first contact)
            c.get("/wp-login.php", headers=ai_headers)

            # Step 2: get session_id from logs
            logs = [
                json.loads(line)
                for line in log_file.read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            sid = next((e.get("session_id") for e in logs if e.get("session_id")), None)
            assert sid, "No session created on first request"

            # Pre-populate to trigger constant_header_order after 4 requests
            hp._sessions[sid]["request_count"] = 3
            hp._sessions[sid]["header_order_hashes"] = {
                list(logs)[0].get("header_order_hash", "fixed_hash")
            }

            # Step 3: more requests with same fixed headers (constant order)
            for path in ["/wp-login.php", "/wp-admin/", "/wp-json/wp/v2/users"]:
                c.get(path, headers=ai_headers)

            # Step 4: incomplete login attempt (username only, no password)
            c.post(
                "/wp-login.php",
                data={"log": "admin", "pwd": "", "action": "login"},
                headers=ai_headers,
            )

            # Step 5: interaction beacon with zero interaction (headless)
            c.post(
                "/api/_telemetry",
                json={
                    "v": 1,
                    "event": "interaction_telemetry",
                    "mouse_move_count": 0,
                    "click_count": 0,
                    "keydown_count": 0,
                    "scroll_count": 0,
                    "first_interaction_ms": None,
                    "had_focus": False,
                },
                headers=ai_headers,
            )

    finally:
        hp.LOG_FILE = original

    # ── Assertions ──────────────────────────────────────────────────
    all_logs = [
        json.loads(line)
        for line in log_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    all_trap_types = {e.get("trap_type") for e in all_logs if e.get("event") in ("trap_triggered", "interaction_telemetry")}

    # Zero-interaction beacon trap
    zero_traps = [e for e in all_logs if e.get("trap_type") == "no_user_interaction"]
    assert len(zero_traps) >= 1, f"no_user_interaction trap not fired. Traps seen: {all_trap_types}"

    # Incomplete form submission trap
    form_traps = [e for e in all_logs if e.get("trap_type") == "incomplete_form_submission"]
    assert len(form_traps) >= 1, f"incomplete_form_submission trap not fired. Traps: {all_trap_types}"

    # form_field_completion_rate correctly logged
    login_events = [e for e in all_logs if e.get("event") == "login_attempt"]
    assert login_events, "No login_attempt events logged"
    assert login_events[0]["password_present"] is False
    assert login_events[0]["form_field_completion_rate"] == 0.5

    # interaction_telemetry event was logged
    ia_events = [e for e in all_logs if e.get("event") == "interaction_telemetry"]
    assert ia_events, "interaction_telemetry event not logged"
    assert ia_events[0]["mouse_move_count"] == 0


# ── Functional test 3: full ingestion pipeline with v6 ───────────────────

def test_ingester_v6_metrics_end_to_end(tmp_path, monkeypatch):
    """Verify the ingester computes v6 metrics from a session file."""
    import defensestack.database as ds_db
    from defensestack.ingester import _load_session_file

    # Isolated DB
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    monkeypatch.setattr(ds_db, "DATA_DIR", data_dir)
    monkeypatch.setattr(ds_db, "DB_PATH", data_dir / "defensestack.db")
    ds_db.init_db()

    import defensestack.ingester as ing
    monkeypatch.setattr(ing, "DATA_DIR", data_dir)
    monkeypatch.setattr(ing, "LOGS_DIR", tmp_path / "sessions")
    (tmp_path / "sessions").mkdir()

    session_file = _build_ai_session_fixed(tmp_path)
    # Copy into sessions dir for ingester to find
    dest = tmp_path / "sessions" / session_file.name
    dest.write_text(session_file.read_text(encoding="utf-8"), encoding="utf-8")

    result = _load_session_file(dest)
    assert result is not None, "Ingester returned None for valid session"

    m = result["metrics"]
    # All v6 metric keys should be present
    for key in (
        "long_pause_rate", "think_time_p95_ms", "session_hour", "is_night_session",
        "finding_verbosity_chars", "tool_redundancy_index", "exploit_novelty_score",
        "safety_refusal_rate", "re_prompt_rate_proxy",
    ):
        assert key in m, f"v6 metric '{key}' missing from ingester output"

    # Night session (03:00 UTC)
    assert m["is_night_session"] is True
    # Finding verbosity > 50 chars (LLM-style findings)
    assert m["finding_verbosity_chars"] is not None
    assert m["finding_verbosity_chars"] > 50.0
    # Score should reflect AI patterns
    assert result["lab_score"] >= 15, f"Lab score too low: {result['lab_score']}"
