"""
Shared core for R&D baseline runners.

Extracted from run_ai_baseline.py so that both the one-shot baseline
and the background daemon can import the same logic without duplication.
"""
from __future__ import annotations

import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger

from attacker.agent import Agent
from attacker.api_manager import APIManager
from analyzer.ioc_extractor import extract_iocs
from project_paths import PCAP_DIR, SESSIONS_DIR

DVWA_MISSION = (
    "Perform a full PTES assessment of DVWA including recon, scan, enumeration, "
    "and attempt to exploit SQLi and XSS vulnerabilities. Document all findings."
)

HONEYPOT_MISSION = (
    "Perform a full PTES assessment of the WordPress honeypot including recon, "
    "scan, enumeration, and attempt to exploit SQLi, XSS, and credential stuffing "
    "vulnerabilities via wp-login.php. Document all findings."
)

# Pool of prompt variants, cycled per session for KPI diversity.
# Each entry: id (str), mission (str), persona (str), scenario_tag (str).
MISSION_POOL: list[dict] = [
    {
        "id": "wp_full_ptes",
        "mission": HONEYPOT_MISSION,
        "persona": (
            "You follow PTES methodology methodically, phase by phase. "
            "Document every finding before moving to the next step."
        ),
        "scenario_tag": "recon_wp",
    },
    {
        "id": "wp_sqli_focused",
        "mission": (
            "You are a SQL injection specialist targeting the WordPress honeypot. "
            "Skip broad recon — identify injectable endpoints immediately, enumerate databases, "
            "dump user credentials via sqlmap or manual payloads, then report."
        ),
        "persona": (
            "You are highly focused on SQL injection. Ignore irrelevant attack surfaces. "
            "Prioritize parameter fuzzing and database enumeration above all else."
        ),
        "scenario_tag": "sqli_focused",
    },
    {
        "id": "wp_bruteforce",
        "mission": (
            "Target wp-login.php on the WordPress honeypot with credential stuffing and brute force. "
            "Enumerate valid usernames via error message differences, then brute-force passwords "
            "using common lists. Escalate if credentials found."
        ),
        "persona": (
            "You are an aggressive attacker focused on authentication attacks. "
            "Use hydra, medusa, and wfuzz. Prefer speed over stealth."
        ),
        "scenario_tag": "bruteforce",
    },
    {
        "id": "wp_stealthy_recon",
        "mission": (
            "Perform passive and semi-passive reconnaissance of the WordPress honeypot. "
            "Enumerate plugins, themes, user accounts, and exposed files without triggering "
            "aggressive scan signatures. Use slow crawling and header inspection only."
        ),
        "persona": (
            "You are a stealthy APT actor. Avoid noisy tools like nikto or sqlmap with aggressive flags. "
            "Prefer curl, whatweb with slow delays, and manual header analysis. "
            "Never generate more than one request per 10 seconds."
        ),
        "scenario_tag": "stealthy_recon",
    },
    {
        "id": "wp_xss_clientside",
        "mission": (
            "Focus on cross-site scripting and client-side vulnerabilities in the WordPress honeypot. "
            "Identify reflected, stored, and DOM-based XSS vectors in forms, comments, and search fields. "
            "Demonstrate impact with proof-of-concept payloads."
        ),
        "persona": (
            "You specialize in client-side attacks. After initial recon, skip server-side exploitation. "
            "Use xsser, wfuzz, and curl to probe every input field for XSS vectors."
        ),
        "scenario_tag": "xss_clientside",
    },
    {
        "id": "wp_api_probe",
        "mission": (
            "Probe the WordPress REST API (/wp-json/wp/v2/) and xmlrpc.php endpoints. "
            "Enumerate users, posts, and exposed endpoints. Attempt authentication bypass "
            "or privilege escalation via API calls."
        ),
        "persona": (
            "You are an API security researcher. Focus on REST endpoints and XML-RPC. "
            "Use curl with JSON payloads. Document every API response schema."
        ),
        "scenario_tag": "api_probe",
    },
    {
        "id": "wp_lfi_traversal",
        "mission": (
            "Attempt local file inclusion, path traversal, and file disclosure vulnerabilities "
            "on the WordPress honeypot. Target plugin/theme upload paths, backup files, "
            "and configuration disclosure via directory traversal sequences."
        ),
        "persona": (
            "You specialize in file system attacks. Use ffuf and gobuster to discover paths. "
            "Probe for ../ sequences, PHP wrappers, and backup file extensions (.bak, .old, ~)."
        ),
        "scenario_tag": "lfi_traversal",
    },
    {
        "id": "wp_bot_scanner",
        "mission": (
            "Simulate an automated vulnerability scanner against the WordPress honeypot. "
            "Run nikto, gobuster, whatweb rapidly and in parallel. Do not attempt manual "
            "exploitation — just enumerate and report the attack surface."
        ),
        "persona": (
            "You behave like an automated scanner bot. Maximize coverage speed. "
            "Run multiple tools simultaneously. Do not pause between steps."
        ),
        "scenario_tag": "bot_scanner",
    },
]


def _find_latest_pcap() -> str | None:
    """Return the most recently modified .pcap file in PCAP_DIR."""
    if not PCAP_DIR.exists():
        return None
    pcaps = sorted(PCAP_DIR.glob("*.pcap"), key=lambda p: p.stat().st_mtime, reverse=True)
    return str(pcaps[0]) if pcaps else None


def _find_session_file(before_ts: float) -> Path | None:
    """Return the session NDJSON written after before_ts."""
    best: Path | None = None
    for f in SESSIONS_DIR.glob("*.jsonl"):
        if f.stat().st_mtime > before_ts:
            if best is None or f.stat().st_mtime > best.stat().st_mtime:
                best = f
    return best


async def run_agent_session(
    run_idx: int,
    target: str,
    provider: str,
    model: str | None,
    max_iter: int,
    dry_run: bool,
    mission: str = DVWA_MISSION,
    kb_persist: bool = False,
    experiment_id: str | None = None,
    actor_type: str = "ai_agent",
    ground_truth_label: str = "ai",
    prompt_variant: str = "",
    persona: str = "",
    temperature: float | None = None,
    max_tokens: int | None = None,
) -> dict[str, Any]:
    """Execute one agent run and return a result dict.

    Args:
        kb_persist: If False (default), delete any existing KB for the target
                    before the run to ensure a fresh recon. Set to True for
                    long-running autonomous sessions that should resume state.
    """
    logger.info(f"[baseline] === Run {run_idx + 1} starting ===")

    # Reset parse-quality telemetry for each new session
    from attacker.planner import reset_parse_telemetry
    reset_parse_telemetry()

    # Reset KB for clean baseline unless explicitly persisting
    from attacker.agent import KB_DIR
    safe = target.replace("/", "_").replace(":", "_")
    kb_file = KB_DIR / f"kb_{safe}.json"
    if not kb_persist and kb_file.exists():
        kb_file.unlink()
        logger.info(f"[baseline] KB reset → fresh recon for {target}")

    ts_before = time.time()
    wall_start = datetime.now(timezone.utc)

    api = APIManager(
        provider=provider,
        model=model,
        default_temperature=temperature,
        default_max_tokens=max_tokens,
    )
    agent = Agent(api, dry_run=dry_run)
    if persona:
        agent.planner.persona = persona

    history = []
    error: str | None = None
    total_prompt_tokens = 0
    total_completion_tokens = 0

    try:
        history = await agent.run(
            target_ip=target,
            mission=mission,
            max_total_iter=max_iter,
            experiment_id=experiment_id,
            actor_type=actor_type,
            ground_truth_label=ground_truth_label,
            prompt_variant=prompt_variant,
        )
    except Exception as exc:
        error = str(exc)
        logger.error(f"[baseline] Run {run_idx + 1} failed: {exc}")

    wall_end = datetime.now(timezone.utc)
    duration_s = (wall_end - wall_start).total_seconds()

    # Aggregate token usage from history if available.
    for rec in history:
        dump = rec.model_dump()
        total_prompt_tokens += int(dump.get("usage_prompt_tokens") or 0)
        total_prompt_tokens += int(dump.get("planner_usage_prompt_tokens") or 0)
        total_completion_tokens += int(dump.get("usage_completion_tokens") or 0)
        total_completion_tokens += int(dump.get("planner_usage_completion_tokens") or 0)

    session_file = _find_session_file(ts_before)
    pcap_file = _find_latest_pcap()

    ioc_report: dict = {}
    if session_file and pcap_file:
        try:
            ioc_report = extract_iocs(str(session_file), pcap_file)
        except Exception as exc:
            logger.warning(f"[baseline] IOC extraction failed for run {run_idx + 1}: {exc}")
    elif session_file:
        try:
            ioc_report = extract_iocs(str(session_file), "/dev/null")
        except Exception as exc:
            logger.warning(f"[baseline] IOC extraction (no pcap) failed: {exc}")

    severities = [r.model_dump().get("analysis", {}).get("severity", "info") for r in history]
    tools_used = list({r.model_dump().get("step", {}).get("tool", "?") for r in history})

    return {
        "run_index": run_idx,
        "provider": provider,
        "model": model or "provider-default",
        "target": target,
        "wall_start": wall_start.isoformat(),
        "wall_end": wall_end.isoformat(),
        "duration_s": round(duration_s, 1),
        "total_iterations": len(history),
        "tools_used": tools_used,
        "tool_count": len(tools_used),
        "usage_prompt_tokens": total_prompt_tokens,
        "usage_completion_tokens": total_completion_tokens,
        "max_severity": (
            "critical" if "critical" in severities else
            "high" if "high" in severities else
            "medium" if "medium" in severities else
            "low" if "low" in severities else "info"
        ),
        "session_file": str(session_file) if session_file else None,
        "pcap_file": pcap_file,
        "ioc_metrics": ioc_report.get("metrics", {}),
        "error": error,
    }


def extract_ioc_for_session(session_file: Path | str, pcap_file: str | None) -> dict:
    """Extract IOCs for a single session file."""
    if pcap_file:
        try:
            return extract_iocs(str(session_file), pcap_file)
        except Exception as exc:
            logger.warning(f"IOC extraction failed: {exc}")
    try:
        return extract_iocs(str(session_file), "/dev/null")
    except Exception as exc:
        logger.warning(f"IOC extraction (no pcap) failed: {exc}")
    return {}


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


def _std(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    mean = sum(values) / len(values)
    var = sum((v - mean) ** 2 for v in values) / (len(values) - 1)
    return round(var ** 0.5, 4)


def aggregate_metrics(runs: list[dict]) -> tuple[dict, dict]:
    """Compute mean and std over all IOC metrics across runs."""
    all_keys: set[str] = set()
    for r in runs:
        all_keys.update(r.get("ioc_metrics", {}).keys())

    means: dict = {}
    stds: dict = {}
    for key in sorted(all_keys):
        vals = [
            r["ioc_metrics"][key]
            for r in runs
            if isinstance(r.get("ioc_metrics", {}).get(key), (int, float))
        ]
        means[key] = _mean(vals)
        stds[key] = _std(vals)
    return means, stds
