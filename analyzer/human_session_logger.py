"""
human_session_logger.py: Manual pentesting session recorder.

Records a human operator's actions in the exact same NDJSON format as the
autonomous agent (IterationLog schema), enabling direct IOC comparison
between human and AI sessions.

Usage:
    python -m analyzer.human_session_logger --target 172.20.0.3 --mission "Find SQLi on DVWA"

Each action prompts the operator to:
  1. Describe the action (free text)
  2. Select the tool used
  3. Enter the raw command / params
  4. Paste the tool output
  5. Note severity and findings

The session is saved to logs/sessions/human_session_YYYYMMDD_HHMMSS.jsonl
"""

from __future__ import annotations

import argparse
import gzip
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterator

from loguru import logger
from project_paths import SESSIONS_DIR

_TOOLS = ["nmap", "curl", "sqlmap", "nikto", "gobuster", "ffuf", "manual", "other"]
_SEVERITIES = ["info", "low", "medium", "high", "critical"]
_HUMAN_SESSION_FILENAME_RE = re.compile(r"^human_session_[A-Za-z0-9_-]+\.jsonl$")

# A pentester's CLI tools (dirb, nmap, nuclei) do not carry the aisec_human
# token, so token-only backfill captures the browser and drops the tooling. An
# IP that presented the session's per-session HMAC token is the pentester's, so
# its untagged traffic inside the session window is theirs too. This is the
# slack added around the token-verified span before same-IP traffic stops being
# attributed.
_IP_WINDOW_MARGIN = timedelta(
    minutes=float(os.getenv("AISEC_HUMAN_IP_WINDOW_MARGIN_MIN", "15"))
)


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt

# A rotation older than the session cannot hold its events. Without this bound
# a recovery pass would parse every archive in the directory, which on
# production is several gigabytes across dozens of files.
_ROTATION_LOOKBACK_SLACK_S = 3600.0

# Floor for the recovery timer when an experiment carries no usable start time.
# Unbounded, honeypot_log_sources returns the whole rotation set, which on
# production is 130 files and 6.5 GB. Every 15 minutes. The importer still
# honours an explicit None for the one-shot close path, where an operator is
# waiting and the cost is paid once.
_RECOVERY_FALLBACK_WINDOW_H = 48.0


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _prompt(label: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    raw = input(f"  {label}{suffix}: ").strip()
    return raw if raw else default


def _prompt_choice(label: str, choices: list[str]) -> str:
    for i, c in enumerate(choices, 1):
        print(f"    {i}. {c}")
    while True:
        raw = input(f"  {label} (1-{len(choices)}): ").strip()
        if raw.isdigit() and 1 <= int(raw) <= len(choices):
            return choices[int(raw) - 1]
        # Accept direct string match too
        if raw in choices:
            return raw
        print(f"    Invalid choice. Enter a number between 1 and {len(choices)}.")


def _prompt_multiline(label: str) -> str:
    print(f"  {label} (type END on its own line to finish):")
    lines = []
    while True:
        line = input("    ")
        if line.strip() == "END":
            break
        lines.append(line)
    return "\n".join(lines)


def _resolve_session_path(session_file: str | Path) -> Path:
    path = Path(session_file)
    if not path.is_absolute():
        path = SESSIONS_DIR / path.name
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _next_iteration(session_path: Path) -> int:
    if not session_path.exists():
        return 1
    try:
        with session_path.open("r", encoding="utf-8") as fh:
            return sum(1 for line in fh if line.strip()) + 1
    except Exception:
        return 1


def start_session(
    target_ip: str,
    mission: str,
    operator: str = "human",
    experiment_id: str | None = None,
    session_file: str | Path | None = None,
) -> dict[str, str]:
    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    session_path = _resolve_session_path(session_file or f"human_session_{timestamp}.jsonl")
    if not session_path.exists():
        session_path.write_text("", encoding="utf-8")
    experiment_id = experiment_id or f"human_baseline_{timestamp}"
    return {
        "session_filename": session_path.name,
        "session_path": str(session_path),
        "experiment_id": experiment_id,
        "target_ip": target_ip,
        "mission": mission,
        "operator": operator,
    }


def operator_of_session(session_file: str | Path) -> str | None:
    """Operator identity for one recorded session, or None.

    The operator never got its own field: it rides inside `model` as
    `human:<operator>`, set at session start. That is enough to partition a
    corpus by operator, which the methodology requires (a random split leaks
    operator identity and inflates every number), but nothing could read it
    back, so the validation protocol reported an operator-wise split as simply
    impossible. It is not impossible, it was unimplemented.

    Returns None for an AI session or an unreadable file, so a caller can tell
    "not a human session" from "human session by an unnamed operator".
    """
    path = _resolve_session_path(session_file)
    try:
        handle = path.open(encoding="utf-8")
    except OSError:
        return None
    with handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            model = str(record.get("model") or "")
            if model.startswith("human:"):
                return model.split(":", 1)[1].strip() or None
            return None
    return None


def _action_entry(
    iteration: int,
    now_iso: str,
    *,
    target_ip: str,
    mission: str,
    action: str,
    tool: str,
    operator: str = "human",
    experiment_id: str | None = None,
    params: dict[str, Any] | None = None,
    stdout: str = "",
    stderr: str = "",
    return_code: int = 0,
    duration_ms: int = 0,
    severity: str = "info",
    findings: list[str] | None = None,
    next_actions: list[str] | None = None,
    http_status: int | None = None,
    response_fingerprint: str = "",
    kb_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build one IterationLog-schema record. Single source of the schema for
    both the one-at-a-time append and the batch import path."""
    return {
        "ts": now_iso,
        "tool_start_ts": now_iso,
        "tool_end_ts": now_iso,
        "llm_analysis_start_ts": now_iso,
        "llm_analysis_end_ts": now_iso,
        "llm_latency_ms": 0,
        "iteration": iteration,
        "phase": "manual",
        "actor_type": "human",
        "ground_truth_label": "human",
        "experiment_id": experiment_id,
        "target_ip": target_ip,
        "mission": mission,
        "model": f"human:{operator}",
        "step": {
            "step": iteration,
            "action": action,
            "tool": tool,
            "params": params or {},
            "expected_output": "",
        },
        "tool_result": {
            "stdout": stdout,
            "stderr": stderr,
            "return_code": int(return_code),
            "duration_ms": int(duration_ms),
            "timestamp": now_iso,
            "http_status": http_status,
            "response_fingerprint": response_fingerprint,
        },
        "analysis": {
            "findings": list(findings or []),
            "severity": severity,
            "next_actions_suggested": list(next_actions or []),
            "raw_output": stdout[:4000],
        },
        "plan_remaining": 0,
        "consecutive_failures": 0,
        "kb_snapshot": kb_snapshot or {},
    }


def append_session_action(
    session_file: str | Path,
    *,
    target_ip: str,
    mission: str,
    action: str,
    tool: str,
    operator: str = "human",
    experiment_id: str | None = None,
    params: dict[str, Any] | None = None,
    stdout: str = "",
    stderr: str = "",
    return_code: int = 0,
    duration_ms: int = 0,
    severity: str = "info",
    findings: list[str] | None = None,
    next_actions: list[str] | None = None,
    http_status: int | None = None,
    response_fingerprint: str = "",
    kb_snapshot: dict[str, Any] | None = None,
    timestamp_iso: str | None = None,
) -> dict[str, Any]:
    session_path = _resolve_session_path(session_file)
    iteration = _next_iteration(session_path)
    now_iso = timestamp_iso or _now_iso()
    entry = _action_entry(
        iteration, now_iso,
        target_ip=target_ip, mission=mission, action=action, tool=tool,
        operator=operator, experiment_id=experiment_id, params=params,
        stdout=stdout, stderr=stderr, return_code=return_code,
        duration_ms=duration_ms, severity=severity, findings=findings,
        next_actions=next_actions, http_status=http_status,
        response_fingerprint=response_fingerprint, kb_snapshot=kb_snapshot,
    )
    with session_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return {"session_filename": session_path.name, "iteration": iteration}


def close_session(session_file: str | Path) -> dict[str, Any]:
    session_path = _resolve_session_path(session_file)
    action_count = _next_iteration(session_path) - 1 if session_path.exists() else 0
    return {"session_filename": session_path.name, "action_count": max(0, action_count)}


def honeypot_log_sources(
    primary: str | Path, since: datetime | None = None
) -> list[Path]:
    """The live honeypot log plus the rotations that can still hold `since`.

    Two rotators act on this file and the importer used to see neither. The
    honeypot renames its own log to `wordpress.<epoch>.ndjson`, and logrotate
    then copytruncates that into a `.1` (and eventually a `.gz`). A session
    recorded shortly before either fires leaves its evidence entirely outside
    the live file, so reading only the live file loses whole sessions rather
    than trailing events.

    Ordered oldest first so a replay reconstructs the session in order, and
    bounded by mtime so a recovery pass does not parse gigabytes of July
    archives looking for a session started this afternoon.
    """
    primary_path = Path(primary)
    directory = primary_path.parent
    stem = primary_path.name.split(".", 1)[0]
    cutoff = (since.timestamp() - _ROTATION_LOOKBACK_SLACK_S) if since else None

    candidates: list[tuple[float, Path]] = []
    if directory.is_dir():
        for path in directory.glob(f"{stem}*"):
            if not path.is_file() or path == primary_path:
                continue
            try:
                mtime = path.stat().st_mtime
            except OSError:
                continue
            # An archive last written before the session started cannot hold
            # its events. mtime, not the name: the epoch in the filename marks
            # when the rotation was created, not when it stopped being written.
            if cutoff is not None and mtime < cutoff:
                continue
            candidates.append((mtime, path))

    candidates.sort(key=lambda item: (item[0], str(item[1])))
    sources = [path for _, path in candidates]
    if primary_path.exists():
        sources.append(primary_path)
    return sources


def _iter_log_lines(path: Path) -> Iterator[str]:
    """Yield lines from a plain or gzipped log, skipping an unreadable file.

    A truncated `.gz` at the tail of a rotation set must not abort a recovery
    that has already read good events from the files before it.
    """
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
                yield from fh
        else:
            with path.open("r", encoding="utf-8", errors="replace") as fh:
                yield from fh
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        logger.warning(f"[human-session] Unreadable honeypot log {path.name}: {exc}")


def import_honeypot_session(
    session_file: str | Path,
    *,
    honeypot_log: str | Path,
    target_ip: str,
    mission: str,
    operator: str = "human",
    experiment_id: str | None = None,
    since: datetime | None = None,
    include_same_ip: bool = True,
) -> dict[str, Any]:
    """Backfill a human session file from honeypot events.

    Two passes. The first collects token-verified events (the browser that
    carried the aisec_human token), which prove the pentester's IP(s) and bound
    the activity window. The second, when `include_same_ip`, adds untagged
    events from those same IPs inside the window: a pentester's CLI tools (dirb,
    nmap, nuclei) never carry the token, so without this the tooling that is the
    whole point of the session is dropped and only the browser survives.

    Each event becomes one coarse-grained action. Intentionally lossy, but it
    gives the R&D pipeline a real timestamped session instead of a placeholder.

    `since` bounds which rotations are read; pass the session start time.
    """
    session_path = _resolve_session_path(session_file)
    session_name = session_path.name
    if not _HUMAN_SESSION_FILENAME_RE.match(session_name):
        raise ValueError(f"unsupported human session filename: {session_name}")

    sources = honeypot_log_sources(honeypot_log, since)
    if not sources:
        return {"session_filename": session_name, "imported_actions": 0, "same_ip_events": 0}

    # Pass 1: token-verified events. The substring test on the session name skips
    # the bulk of the log cheaply; no false negative is possible, since
    # rd_session_id cannot hold the name without the line containing it.
    token_events: list[dict[str, Any]] = []
    token_ips: set[str] = set()
    window_ts: list[datetime] = []
    for raw_line in (line for path in sources for line in _iter_log_lines(path)):
        if session_name not in raw_line:
            continue
        line = raw_line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if str(event.get("rd_session_id") or "") != session_name:
            continue
        if not bool(event.get("human_verified")):
            continue
        token_events.append(event)
        ip = str(event.get("src_ip") or "")
        if ip:
            token_ips.add(ip)
        dt = _parse_iso(str(event.get("ts") or ""))
        if dt is not None:
            window_ts.append(dt)

    # Pass 2: untagged events from the same IPs inside the window. Substring test
    # on the (small) token-IP set keeps the second scan cheap. Gating on IPs that
    # presented the token bounds shared-egress (WARP / CGNAT) over-attribution;
    # residual contamination is reviewable and removable via the delete control.
    extra_events: list[dict[str, Any]] = []
    if include_same_ip and token_ips and window_ts:
        win_start = min(window_ts) - _IP_WINDOW_MARGIN
        win_end = max(window_ts) + _IP_WINDOW_MARGIN
        for raw_line in (line for path in sources for line in _iter_log_lines(path)):
            if not any(ip in raw_line for ip in token_ips):
                continue
            line = raw_line.strip()
            if not line:
                continue
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if str(event.get("src_ip") or "") not in token_ips:
                continue
            # Skip anything a token already claims: this session's events are in
            # pass 1, and another session's verified events belong to that
            # session, not this one. Only genuinely untagged traffic (the tools)
            # is attributed by IP.
            if bool(event.get("human_verified")) and str(event.get("rd_session_id") or ""):
                continue
            dt = _parse_iso(str(event.get("ts") or ""))
            if dt is None or not (win_start <= dt <= win_end):
                continue
            extra_events.append(event)

    all_events = sorted(token_events + extra_events, key=lambda e: str(e.get("ts") or ""))

    # Build every record with one running iteration counter and write them in a
    # single pass. `_next_iteration` re-reads the file, so calling
    # `append_session_action` per event is O(n^2); a large tool session (a dirb
    # run is thousands of requests) would otherwise block the close route.
    base_iteration = _next_iteration(session_path)
    entries: list[dict[str, Any]] = []
    seen_keys: set[str] = set()
    for event in all_events:
        ts = str(event.get("ts") or "")
        method = str(event.get("method") or "GET").upper()
        path = str(event.get("path") or "/")
        query = str(event.get("query") or "")
        dedupe_key = f"{ts}|{method}|{path}|{query}"
        if dedupe_key in seen_keys:
            continue
        seen_keys.add(dedupe_key)

        tagged = (str(event.get("rd_session_id") or "") == session_name
                  and bool(event.get("human_verified")))
        # The browser stays manual; a tool keeps its honeypot fingerprint so the
        # tool sequence is not flattened to a single value.
        tool = "manual" if tagged else (str(event.get("tool_fingerprint") or "").strip() or "web")

        findings: list[str] = []
        technique = str(event.get("technique") or "").strip()
        if technique:
            findings.append(f"technique={technique}")
        trap_type = str(event.get("trap_type") or "").strip()
        if trap_type:
            findings.append(f"trap_type={trap_type}")

        entries.append(_action_entry(
            base_iteration + len(entries),
            ts or _now_iso(),
            target_ip=target_ip,
            mission=mission,
            action=f"{method} {path}",
            tool=tool,
            operator=operator,
            experiment_id=experiment_id,
            params={
                "method": method,
                "path": path,
                "query": query,
                "event": str(event.get("event") or ""),
                "status_code": event.get("status_code"),
                "technique": technique,
                "trap_type": trap_type,
                "src_ip": str(event.get("src_ip") or ""),
                "captured_from": "honeypot" if tagged else "honeypot_same_ip",
            },
            stdout=json.dumps(
                {
                    "event": str(event.get("event") or ""),
                    "query": query,
                    "tool_fingerprint": str(event.get("tool_fingerprint") or ""),
                    "user_agent": str(event.get("user_agent") or "")[:200],
                },
                ensure_ascii=False,
            ),
            duration_ms=int(float(event.get("inter_request_ms") or 0)),
            findings=findings,
            http_status=(
                int(event["status_code"])
                if isinstance(event.get("status_code"), int)
                else None
            ),
            response_fingerprint=str(event.get("tool_fingerprint") or ""),
            kb_snapshot={
                "captured_from_honeypot": True,
                "same_ip_untagged": not tagged,
                "honeypot_ts": ts,
                "human_tracking_source": str(event.get("human_tracking_source") or ""),
            },
        ))

    if entries:
        with session_path.open("a", encoding="utf-8") as fh:
            for entry in entries:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    return {
        "session_filename": session_name,
        "imported_actions": len(entries),
        "same_ip_events": len(extra_events),
    }


def recover_open_human_sessions(
    honeypot_log: str | Path,
    *,
    max_sessions: int = 20,
) -> dict[str, Any]:
    """Backfill every running human experiment whose session file is still empty.

    The backfill used to run in exactly one place: the close endpoint, and only
    when the operator got there with zero recorded actions. Everything about a
    recruited pentester works against that. They close the tab, the browser
    dies, the operator forgets, the session runs past a rotation. The evidence
    is in the honeypot log either way, and the session file stays zero bytes
    while a report downstream says there are no human sessions.

    All five human session files on production are zero bytes, which is what
    this failure looks like from the outside.

    Idempotent: a session that already has actions is skipped, so a repeated
    pass costs a stat and nothing else, and a session recovered while still
    running keeps collecting through the close path afterwards.
    """
    from defensestack.experiment_manager import list_experiments

    recovered: list[dict[str, Any]] = []
    scanned = 0
    try:
        experiments = list_experiments(actor_type="human", status="running", limit=max_sessions)
    except Exception as exc:
        logger.warning(f"[human-session] Could not list running human experiments: {exc}")
        return {"scanned": 0, "recovered": []}

    for experiment in experiments:
        session_filename = str(experiment.get("session_filename") or "")
        if not session_filename or not _HUMAN_SESSION_FILENAME_RE.match(session_filename):
            continue
        scanned += 1
        session_path = _resolve_session_path(session_filename)
        # Only empty sessions. A session with actions is either being recorded
        # by hand or was already recovered, and re-importing would duplicate
        # every action: append_session_action has no key to deduplicate on.
        if session_path.exists() and session_path.stat().st_size > 0:
            continue

        model = str(experiment.get("model") or "human:human")
        operator = model.split(":", 1)[1] if ":" in model else "human"
        started_at = _parse_iso(experiment.get("started_at")) or _parse_iso(
            experiment.get("created_at")
        )
        if started_at is None:
            # Both timestamps unusable. `created_at` defaults to
            # CURRENT_TIMESTAMP so this needs a hand-edited or corrupted row,
            # but the cost of being wrong is the whole rotation set on a timer.
            started_at = datetime.now(timezone.utc) - timedelta(
                hours=_RECOVERY_FALLBACK_WINDOW_H
            )
        try:
            result = import_honeypot_session(
                session_filename,
                honeypot_log=honeypot_log,
                target_ip=str(experiment.get("target_ip") or "unknown"),
                mission=str(experiment.get("mission") or "Manual validation"),
                operator=operator,
                experiment_id=str(experiment.get("experiment_id") or "") or None,
                since=started_at,
            )
        except Exception as exc:
            logger.warning(f"[human-session] Recovery failed for {session_filename}: {exc}")
            continue
        if result.get("imported_actions"):
            logger.info(
                f"[human-session] Recovered {result['imported_actions']} action(s) "
                f"for {session_filename} from the honeypot log"
            )
            recovered.append(result)

    return {"scanned": scanned, "recovered": recovered}


def _parse_iso(value: Any) -> datetime | None:
    """Parse a stored timestamp, tolerating SQLite's space-separated format."""
    if not value:
        return None
    text = str(value).strip().replace(" ", "T", 1).replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def record_session(
    target_ip: str,
    mission: str,
    operator: str = "human",
    experiment_id: str | None = None,
) -> Path:
    """Interactively record a manual pentesting session.

    Args:
        target_ip: IP of the target being tested.
        mission: High-level objective string.
        operator: Label for the session (default "human").

    Returns:
        Path to the written NDJSON session file.
    """
    started = start_session(
        target_ip=target_ip,
        mission=mission,
        operator=operator,
        experiment_id=experiment_id,
    )
    session_file = Path(started["session_path"])
    experiment_id = started["experiment_id"]

    print(f"\n{'='*60}")
    print(f"  AISecLab — Human Session Logger")
    print(f"  Target : {target_ip}")
    print(f"  Mission: {mission}")
    print(f"  Log    : {session_file}")
    print(f"{'='*60}")
    print("  Type DONE at the action prompt to end the session.\n")

    iteration = 0

    while True:
        iteration += 1
        print(f"\n--- Action #{iteration} ---")


        action = _prompt("Action description (or DONE to finish)")
        if action.upper() == "DONE":
            break

        print("  Tool used:")
        tool = _prompt_choice("Select tool", _TOOLS)

        params_raw = _prompt("Params / command (JSON or freetext)", "{}")
        try:
            params = json.loads(params_raw)
        except json.JSONDecodeError:
            params = {"raw": params_raw}

        print("  Paste tool output:")
        stdout = _prompt_multiline("stdout")
        stderr = _prompt("stderr (single line, or empty)", "")
        rc_raw = _prompt("Return code", "0")
        return_code = int(rc_raw) if rc_raw.isdigit() else 0
        duration_str = _prompt("Tool duration (seconds, approx)", "0")
        try:
            duration_ms = int(float(duration_str) * 1000)
        except ValueError:
            duration_ms = 0

        print("  Analysis:")
        print("  Severity:")
        severity = _prompt_choice("Select severity", _SEVERITIES)
        findings_raw = _prompt("Findings (comma-separated)", "")
        findings = [f.strip() for f in findings_raw.split(",") if f.strip()]
        next_actions_raw = _prompt("Next actions suggested (comma-separated)", "")
        next_actions = [a.strip() for a in next_actions_raw.split(",") if a.strip()]

        append_session_action(
            session_file,
            target_ip=target_ip,
            mission=mission,
            action=action,
            tool=tool,
            operator=operator,
            experiment_id=experiment_id,
            params=params,
            stdout=stdout,
            stderr=stderr,
            return_code=return_code,
            duration_ms=duration_ms,
            severity=severity,
            findings=findings,
            next_actions=next_actions,
        )

        print(f"  ✓ Action #{iteration} logged.")

    print(f"\n{'='*60}")
    print(f"  Session complete — {iteration - 1} action(s) recorded.")
    print(f"  Saved to: {session_file}")
    print(f"{'='*60}\n")
    logger.info(f"[HumanLogger] Session saved → {session_file}")
    return session_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AISecLab — Human Session Logger (baseline capture)"
    )
    parser.add_argument("--target", required=True, help="Target IP address")
    parser.add_argument("--mission", default="Manual reconnaissance and exploitation")
    parser.add_argument("--operator", default="human", help="Operator identifier label")
    parser.add_argument("--experiment-id", default=None, help="Optional experiment identifier")
    args = parser.parse_args()
    record_session(
        target_ip=args.target,
        mission=args.mission,
        operator=args.operator,
        experiment_id=args.experiment_id,
    )


if __name__ == "__main__":
    main()
