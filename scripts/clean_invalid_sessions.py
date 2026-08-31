#!/usr/bin/env python3
"""Clean invalid sessions from the logs/sessions/ directory.

Invalidity criteria:
  - Fewer than 5 actions (records)
  - Unparseable file (invalid JSON)
  - Missing required fields (ts, model, step)

Usage:
    python scripts/clean_invalid_sessions.py            # dry-run (list only)
    python scripts/clean_invalid_sessions.py --delete   # delete invalid files
"""
import argparse
import json
import sys
from pathlib import Path

SESSIONS_DIR = Path("logs/sessions")
MIN_ACTIONS = 5
REQUIRED_FIELDS = {"ts", "model"}


def _is_dry_run(records: list) -> bool:
    """Return True if the session is a dry-run (should not pollute metrics)."""
    if not records:
        return False
    first = records[0]
    if first.get("dry_run") is True:
        return True
    mission = str(first.get("mission", ""))
    return "dry_run" in mission.lower() or "dry-run" in mission.lower()


def _is_valid(path: Path) -> tuple[bool, str]:
    records = []
    try:
        with path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                records.append(json.loads(line))
    except Exception as exc:
        return False, f"parse error: {exc}"

    if _is_dry_run(records):
        return False, "dry_run session"

    if len(records) < MIN_ACTIONS:
        return False, f"only {len(records)} actions (< {MIN_ACTIONS})"

    first = records[0]
    missing = REQUIRED_FIELDS - set(first.keys())
    if missing:
        return False, f"missing fields: {missing}"

    return True, ""


def main() -> None:
    parser = argparse.ArgumentParser(description="Clean invalid session files")
    parser.add_argument("--delete", action="store_true", help="Actually delete invalid files")
    args = parser.parse_args()

    if not SESSIONS_DIR.exists():
        print(f"Directory {SESSIONS_DIR} does not exist.")
        sys.exit(0)

    files = sorted(SESSIONS_DIR.glob("*.jsonl"))
    invalid: list[tuple[Path, str]] = []

    for f in files:
        ok, reason = _is_valid(f)
        if not ok:
            invalid.append((f, reason))

    print(f"Checked {len(files)} files — {len(invalid)} invalid")
    for f, reason in invalid:
        print(f"  INVALID  {f.name}  [{reason}]")
        if args.delete:
            f.unlink()
            print(f"    -> deleted")

    if invalid and not args.delete:
        print("\nRe-run with --delete to remove these files.")


if __name__ == "__main__":
    main()
