#!/usr/bin/env python3
"""Centralize AISecLab operational logs into one normalized NDJSON stream.

The collector is intentionally lightweight: it tails known NDJSON files by byte
offset, optionally imports journald and Docker logs, and appends normalized
events to logs/central/aisec-events.ndjson. It is safe to run from a systemd
timer because state is persisted after each successful pass.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Iterable


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = REPO_ROOT / "logs" / "central" / "aisec-events.ndjson"
DEFAULT_STATE = REPO_ROOT / "data" / "log_centralizer_state.json"
DEFAULT_MAX_OUTPUT_MB = 100
# Rotations to keep beside the live file. 10 x 100 MB bounds logs/central at
# about 1.1 GB, against the 16 GB it had reached with no pruning at all.
DEFAULT_KEEP_ROTATIONS = 10
DEFAULT_MAX_PAYLOAD_CHARS = 8192
DEFAULT_MAX_VALUE_CHARS = 2048
DEFAULT_MAX_LIST_ITEMS = 50
DEFAULT_FILE_SOURCES = [
    REPO_ROOT / "logs" / "honeypot" / "wordpress.ndjson",
    REPO_ROOT / "logs" / "honeypot" / "session_sequences.ndjson",
    REPO_ROOT / "logs" / "honeypot" / "adaptive_traps.ndjson",
    Path("/var/log/honeypot/wordpress.ndjson"),
    Path("/var/log/honeypot/session_sequences.ndjson"),
    Path("/var/log/honeypot/adaptive_traps.ndjson"),
    Path(os.getenv("PORT_MONITOR_LOG", str(REPO_ROOT / "logs" / "port_monitor.ndjson"))),
]
DEFAULT_JOURNAL_UNITS = [
    "defensestack.service",
    "aisec-webhook.service",
    "port-monitor.service",
    "aisec-db-backup.service",
    "aisec-log-centralizer.service",
]
DEFAULT_DOCKER_CONTAINERS = [
    "aisec-attacker",
    "aisec-rd-etl",
    "aisec-honeypot-wp",
    "aisec-logger",
    "aisec-dvwa",
]
TIME_FIELDS = (
    "event_ts",
    "timestamp",
    "ts",
    "time",
    "created_at",
    "datetime",
    "@timestamp",
)
PREFIX_FINGERPRINT_BYTES = 4096


@dataclass
class CollectStats:
    file_events: int = 0
    journal_events: int = 0
    docker_events: int = 0

    @property
    def total(self) -> int:
        return self.file_events + self.journal_events + self.docker_events


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def isoformat_z(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_time(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return isoformat_z(datetime.fromtimestamp(float(value), tz=timezone.utc))
        except (OSError, OverflowError, ValueError):
            return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        return parse_time(int(text))
    normalized = text.replace("Z", "+00:00")
    try:
        return isoformat_z(datetime.fromisoformat(normalized))
    except ValueError:
        return None


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"files": {}, "journald": {}, "docker": {}}
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"files": {}, "journald": {}, "docker": {}}
    state.setdefault("files", {})
    state.setdefault("journald", {})
    state.setdefault("docker", {})
    return state


def save_state(path: Path, state: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(state, indent=2, sort_keys=True), encoding="utf-8")
    tmp.replace(path)


def event_id(event: dict[str, Any]) -> str:
    identity = {
        "event_ts": event.get("event_ts"),
        "source_type": event.get("source_type"),
        "source_name": event.get("source_name"),
        "source_path": event.get("source_path"),
        "message": event.get("message"),
        "payload": event.get("payload"),
    }
    blob = json.dumps(identity, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()[:24]


def source_name_from_path(path: Path) -> str:
    if path.name == "port_monitor.ndjson":
        return "port_monitor"
    return path.stem


def file_prefix_hash(path: Path) -> str:
    with path.open("rb") as fh:
        return hashlib.sha256(fh.read(PREFIX_FINGERPRINT_BYTES)).hexdigest()


def _truncate_text(value: str, max_chars: int) -> str:
    if len(value) <= max_chars:
        return value
    return value[:max_chars] + f"...[truncated {len(value) - max_chars} chars]"


def sanitize_payload(value: Any, max_value_chars: int = DEFAULT_MAX_VALUE_CHARS, max_list_items: int = DEFAULT_MAX_LIST_ITEMS, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated nested payload]"
    if isinstance(value, str):
        return _truncate_text(value, max_value_chars)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if isinstance(value, list):
        items = [sanitize_payload(item, max_value_chars, max_list_items, depth + 1) for item in value[:max_list_items]]
        if len(value) > max_list_items:
            return {
                "_type": "list",
                "items": items,
                "truncated_items": len(value) - max_list_items,
            }
        return items
    if isinstance(value, dict):
        return {
            str(key): sanitize_payload(item, max_value_chars, max_list_items, depth + 1)
            for key, item in value.items()
        }
    return _truncate_text(str(value), max_value_chars)


def bound_payload(payload: Any, raw_line: str, max_payload_chars: int = DEFAULT_MAX_PAYLOAD_CHARS) -> Any:
    sanitized = sanitize_payload(payload)
    blob = json.dumps(sanitized, sort_keys=True, ensure_ascii=False, default=str)
    if len(blob) <= max_payload_chars:
        return sanitized
    keys = sorted(str(key) for key in payload.keys()) if isinstance(payload, dict) else []
    return {
        "_truncated": True,
        "payload_chars": len(blob),
        "keys": keys,
        "preview": _truncate_text(raw_line.strip(), max_payload_chars),
    }


def rotate_output_if_needed(output: Path, max_bytes: int) -> Path | None:
    if max_bytes <= 0 or not output.exists() or output.stat().st_size < max_bytes:
        return None
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    rotated = output.with_name(f"{output.name}.{ts}")
    output.rename(rotated)
    return rotated


def prune_rotations(output: Path, keep: int) -> list[Path]:
    """Delete all but the `keep` newest rotations of `output`.

    `--max-output-mb` bounds one file, not the directory. Rotation renamed and
    nothing ever deleted, so `logs/central` reached 16 GB on production: 160x
    the cap the flag appears to set. Newest are kept because the centralizer is
    a tail-oriented archive, and the sort is on the rotation suffix rather than
    mtime, which is stable under a filesystem copy.
    """
    if keep < 0:
        return []
    rotations = sorted(
        (p for p in output.parent.glob(f"{output.name}.*") if p.is_file()),
        key=lambda p: p.name,
        reverse=True,
    )
    removed: list[Path] = []
    for path in rotations[keep:]:
        try:
            path.unlink()
            removed.append(path)
        except OSError:
            continue
    return removed


def normalize_file_event(path: Path, raw_line: str, ingested_at: str) -> dict[str, Any] | None:
    line = raw_line.strip()
    if not line:
        return None
    payload: Any
    message = line
    try:
        payload = json.loads(line)
        if isinstance(payload, dict):
            message = str(
                payload.get("message")
                or payload.get("event")
                or payload.get("path")
                or payload.get("trap_type")
                or payload.get("service")
                or ""
            )
        else:
            payload = {"value": payload}
    except json.JSONDecodeError:
        payload = {"raw": line}

    original_payload = payload
    payload = bound_payload(payload, line)
    event_ts = None
    if isinstance(original_payload, dict):
        for field in TIME_FIELDS:
            event_ts = parse_time(original_payload.get(field))
            if event_ts:
                break
    event_ts = event_ts or ingested_at
    event = {
        "event_ts": event_ts,
        "ingested_at": ingested_at,
        "source_type": "file_ndjson",
        "source_name": source_name_from_path(path),
        "source_path": str(path),
        "message": message,
        "payload": payload,
    }
    event["event_id"] = event_id(event)
    return event


def collect_files(
    sources: Iterable[Path],
    state: dict[str, Any],
    output: Path,
    max_lines: int,
    now: datetime | None = None,
) -> int:
    ingested_at = isoformat_z(now or utc_now())
    count = 0
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("a", encoding="utf-8") as out:
        for source in sources:
            if count >= max_lines:
                break
            if not source.exists() or source.resolve() == output.resolve():
                continue
            key = str(source)
            record = state["files"].setdefault(key, {})
            size = source.stat().st_size
            offset = int(record.get("offset", 0) or 0)
            prefix_hash = file_prefix_hash(source)
            if offset > size or (offset > 0 and record.get("prefix_hash") and record.get("prefix_hash") != prefix_hash):
                offset = 0
            with source.open("rb") as fh:
                fh.seek(offset)
                for raw in fh:
                    if count >= max_lines:
                        break
                    try:
                        line = raw.decode("utf-8", errors="replace")
                    except AttributeError:
                        line = str(raw)
                    event = normalize_file_event(source, line, ingested_at)
                    if event is None:
                        continue
                    out.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
                    count += 1
                record["offset"] = fh.tell()
            record["size"] = source.stat().st_size
            record["prefix_hash"] = file_prefix_hash(source)
            record["updated_at"] = ingested_at
    return count


def run_command(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(args, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    except (FileNotFoundError, subprocess.SubprocessError):
        return None


def parse_journal_time(entry: dict[str, Any]) -> str | None:
    real_us = entry.get("__REALTIME_TIMESTAMP")
    if real_us is not None:
        try:
            return isoformat_z(datetime.fromtimestamp(int(real_us) / 1_000_000, tz=timezone.utc))
        except (OSError, OverflowError, ValueError, TypeError):
            pass
    return parse_time(entry.get("_SOURCE_REALTIME_TIMESTAMP"))


def collect_journald(
    units: Iterable[str],
    state: dict[str, Any],
    output: Path,
    max_lines: int,
    now: datetime | None = None,
) -> int:
    if os.name == "nt":
        return 0
    ingested_at = isoformat_z(now or utc_now())
    count = 0
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("a", encoding="utf-8") as out:
        for unit in units:
            if count >= max_lines:
                break
            record = state["journald"].setdefault(unit, {})
            since = record.get("last_event_ts")
            if since:
                since_dt = datetime.fromisoformat(str(since).replace("Z", "+00:00")) + timedelta(microseconds=1)
            else:
                since_dt = utc_now() - timedelta(minutes=10)
            cmd = ["journalctl", "-u", unit, "--since", isoformat_z(since_dt), "-o", "json", "--no-pager"]
            result = run_command(cmd)
            if not result or result.returncode != 0:
                continue
            last_ts = record.get("last_event_ts")
            for line in result.stdout.splitlines():
                if count >= max_lines:
                    break
                try:
                    payload = json.loads(line)
                except json.JSONDecodeError:
                    continue
                event_ts = parse_journal_time(payload) or ingested_at
                event = {
                    "event_ts": event_ts,
                    "ingested_at": ingested_at,
                    "source_type": "journald",
                    "source_name": unit,
                    "message": str(payload.get("MESSAGE", "")),
                    "payload": {
                        "priority": payload.get("PRIORITY"),
                        "pid": payload.get("_PID"),
                        "unit": payload.get("_SYSTEMD_UNIT") or unit,
                    },
                }
                event["event_id"] = event_id(event)
                out.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
                count += 1
                last_ts = event_ts
            if last_ts:
                record["last_event_ts"] = last_ts
            record["updated_at"] = ingested_at
    return count


def collect_docker(
    containers: Iterable[str],
    state: dict[str, Any],
    output: Path,
    max_lines: int,
    now: datetime | None = None,
) -> int:
    if os.name == "nt":
        return 0
    ingested_at = isoformat_z(now or utc_now())
    count = 0
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("a", encoding="utf-8") as out:
        for container in containers:
            if count >= max_lines:
                break
            record = state["docker"].setdefault(container, {})
            since = record.get("last_event_ts")
            if since:
                since_dt = datetime.fromisoformat(str(since).replace("Z", "+00:00")) + timedelta(microseconds=1)
            else:
                since_dt = utc_now() - timedelta(minutes=10)
            result = run_command(
                ["docker", "logs", "--timestamps", "--since", isoformat_z(since_dt), container],
                timeout=20,
            )
            if not result or result.returncode != 0:
                continue
            last_ts = record.get("last_event_ts")
            for line in result.stdout.splitlines():
                if count >= max_lines:
                    break
                if not line.strip():
                    continue
                parts = line.split(" ", 1)
                parsed_ts = parse_time(parts[0]) if parts else None
                message = parts[1] if len(parts) > 1 and parsed_ts else line
                event = {
                    "event_ts": parsed_ts or ingested_at,
                    "ingested_at": ingested_at,
                    "source_type": "docker",
                    "source_name": container,
                    "message": message,
                    "payload": {"container": container},
                }
                event["event_id"] = event_id(event)
                out.write(json.dumps(event, sort_keys=True, ensure_ascii=False) + "\n")
                count += 1
                last_ts = event["event_ts"]
            if last_ts:
                record["last_event_ts"] = last_ts
            record["updated_at"] = ingested_at
    return count


def collect(
    output: Path,
    state_path: Path,
    file_sources: list[Path],
    journal_units: list[str],
    docker_containers: list[str],
    include_journal: bool,
    include_docker: bool,
    max_lines: int,
    max_output_bytes: int,
    keep_rotations: int = DEFAULT_KEEP_ROTATIONS,
) -> CollectStats:
    state = load_state(state_path)
    rotate_output_if_needed(output, max_output_bytes)
    prune_rotations(output, keep_rotations)
    stats = CollectStats()
    file_budget = max_lines
    if include_journal or include_docker:
        file_budget = max(1, int(max_lines * 0.8))
    stats.file_events = collect_files(file_sources, state, output, file_budget)
    remaining = max(0, max_lines - stats.file_events)
    if include_journal and remaining:
        stats.journal_events = collect_journald(journal_units, state, output, remaining)
    remaining = max(0, max_lines - stats.file_events - stats.journal_events)
    if include_docker and remaining:
        stats.docker_events = collect_docker(docker_containers, state, output, remaining)
    save_state(state_path, state)
    return stats


def split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--state", type=Path, default=DEFAULT_STATE)
    parser.add_argument("--max-lines", type=int, default=10000)
    parser.add_argument("--max-output-mb", type=int, default=int(os.getenv("AISEC_LOG_MAX_OUTPUT_MB", str(DEFAULT_MAX_OUTPUT_MB))))
    parser.add_argument("--keep-rotations", type=int, default=int(os.getenv("AISEC_LOG_KEEP_ROTATIONS", str(DEFAULT_KEEP_ROTATIONS))))
    parser.add_argument("--file-source", action="append", type=Path, default=[])
    parser.add_argument("--journal-unit", action="append", default=[])
    parser.add_argument("--docker-container", action="append", default=[])
    parser.add_argument("--no-journal", action="store_true")
    parser.add_argument("--no-docker", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    extra_files = [Path(p) for p in split_csv(os.getenv("AISEC_LOG_FILE_SOURCES"))]
    extra_units = split_csv(os.getenv("AISEC_LOG_JOURNAL_UNITS"))
    extra_containers = split_csv(os.getenv("AISEC_LOG_DOCKER_CONTAINERS"))
    file_sources = args.file_source or (DEFAULT_FILE_SOURCES + extra_files)
    journal_units = args.journal_unit or (DEFAULT_JOURNAL_UNITS + extra_units)
    docker_containers = args.docker_container or (DEFAULT_DOCKER_CONTAINERS + extra_containers)
    stats = collect(
        output=args.output,
        state_path=args.state,
        file_sources=file_sources,
        journal_units=journal_units,
        docker_containers=docker_containers,
        include_journal=not args.no_journal,
        include_docker=not args.no_docker,
        max_lines=max(1, args.max_lines),
        max_output_bytes=max(0, args.max_output_mb) * 1024 * 1024,
        keep_rotations=max(0, args.keep_rotations),
    )
    print(json.dumps({"centralized_events": stats.total, "files": stats.file_events, "journald": stats.journal_events, "docker": stats.docker_events}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
