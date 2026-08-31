#!/usr/bin/env python3
"""Rebuild a human session file from the honeypot log with same-IP attribution.

The live backfill used to attribute only token-tagged (browser) traffic, so a
session where the operator also ran CLI tools (dirb, nmap, nuclei) captured the
browser and dropped the tools. `import_honeypot_session` now attributes untagged
traffic from the pentester's token-proven IP(s) within the session window. This
re-applies it to a session recorded before the fix: it backs the file up,
truncates it, and re-imports. Read-only against the honeypot log; the only write
is to the session file (with a timestamped backup kept beside it).

    PYTHONPATH=. python scripts/rebuild_human_session.py
    PYTHONPATH=. python scripts/rebuild_human_session.py --session human_session_20260802_130153.jsonl
    PYTHONPATH=. python scripts/rebuild_human_session.py --no-same-ip   # old behaviour, for comparison
"""
from __future__ import annotations

import argparse
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.human_session_logger import import_honeypot_session  # noqa: E402
from defensestack.human_session_tracking import _load_experiment  # noqa: E402
from project_paths import HONEYPOT_LOG_DIR, SESSIONS_DIR  # noqa: E402

_HONEYPOT_LOG = HONEYPOT_LOG_DIR / "wordpress.ndjson"


def _newest_human_session() -> Path | None:
    files = sorted(
        SESSIONS_DIR.glob("human_session_*.jsonl"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return files[0] if files else None


def _session_start(name: str) -> datetime | None:
    try:
        stamp = name[len("human_session_"):-len(".jsonl")]
        return datetime.strptime(stamp, "%Y%m%d_%H%M%S").replace(tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None


def _count_actions(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--session", help="human session filename (default: newest)")
    ap.add_argument("--no-same-ip", action="store_true",
                    help="token-only backfill (pre-fix behaviour), for comparison")
    args = ap.parse_args(argv)

    path = (SESSIONS_DIR / args.session) if args.session else _newest_human_session()
    if path is None or not path.exists():
        print("No human session found in", SESSIONS_DIR)
        return 1
    name = path.name

    exp = _load_experiment(name) or {}
    model = str(exp.get("model") or "human:human")
    operator = model.split(":", 1)[1] if ":" in model else "human"
    target_ip = str(exp.get("target_ip") or "unknown")
    mission = str(exp.get("mission") or "Manual validation")
    experiment_id = str(exp.get("experiment_id") or "")

    before = _count_actions(path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    backup = path.with_name(f"{name}.pre-rebuild-{stamp}")
    shutil.copy2(path, backup)
    path.write_text("", encoding="utf-8")

    result = import_honeypot_session(
        path,
        honeypot_log=_HONEYPOT_LOG,
        target_ip=target_ip,
        mission=mission,
        operator=operator,
        experiment_id=experiment_id or None,
        since=_session_start(name),
        include_same_ip=not args.no_same_ip,
    )
    after = int(result.get("imported_actions", 0))

    print(f"Session        : {name}")
    print(f"Backup         : {backup.name}")
    print(f"Actions before : {before}")
    print(f"Actions after  : {after}  (same-IP tool events added: {result.get('same_ip_events', 0)})")

    if after == 0:
        # Never leave the session empty on a failed rebuild.
        shutil.copy2(backup, path)
        print("Rebuild produced 0 actions; restored the backup.")
        return 1
    print("Rebuilt. Re-run scripts/check_human_parity.py to see the new score.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
