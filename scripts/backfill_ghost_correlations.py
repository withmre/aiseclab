"""Backfill R&D correlations for ghost sessions (sessions with zero correlation).

Ghost sessions are real AI agent runs that were never linked to a SIEM
attacker IP.  This script scans every session in the database, identifies
those without any rd_correlations row, and retries correlation with an
enlarged time-window slack.

Two correlation strategies are attempted per ghost, in order:
  1. Header match (correlate_session_by_header): high confidence.
  2. Time-window match (correlate_session_by_time_window): medium/low.

Sessions whose window predates the available honeypot log cannot be
matched and are reported as unrecoverable so calibration can exclude them.

Usage:
    PYTHONPATH=. python scripts/backfill_ghost_correlations.py [--dry-run] [--slack 1800]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

# Ensure the project root is importable when the script is run directly.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from defensestack.database import _get_connection  # noqa: E402
from defensestack.rd_correlator import (  # noqa: E402
    correlate_session_by_header,
    correlate_session_by_time_window,
)


def list_ghost_sessions() -> list[dict]:
    """Return session rows that have no entry in rd_correlations."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT s.filename, s.model, s.start_time, s.duration_s,
                   s.iterations, s.max_severity, s.target, s.ai_score
            FROM sessions s
            WHERE s.filename IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM rd_correlations rc
                  WHERE rc.session_filename = s.filename
              )
            ORDER BY s.created_at DESC
            """
        ).fetchall()
    finally:
        conn.close()
    return [dict(r) for r in rows]


def backfill_one(filename: str, slack_seconds: int) -> dict:
    """Attempt correlation for one ghost session. Returns a result dict."""
    header = correlate_session_by_header(filename)
    if header:
        return {"filename": filename, "method": "header", "matches": len(header)}

    time_win = correlate_session_by_time_window(filename, slack_seconds=slack_seconds)
    if time_win:
        return {"filename": filename, "method": "time_window", "matches": len(time_win)}

    return {"filename": filename, "method": "none", "matches": 0}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Only list ghosts without attempting correlation.",
    )
    parser.add_argument(
        "--slack",
        type=int,
        default=1800,
        help="Time-window slack in seconds (default: 1800 = 30 min).",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=0,
        help="Max ghosts to process (0 = all).",
    )
    args = parser.parse_args()

    ghosts = list_ghost_sessions()
    print(f"Ghost sessions found: {len(ghosts)}")

    if args.dry_run:
        for g in ghosts[:50]:
            print(
                f"  {g['filename']} | sev={g['max_severity']} | "
                f"dur={g['duration_s']:.0f}s | target={g['target']}"
            )
        if len(ghosts) > 50:
            print(f"  ... and {len(ghosts) - 50} more (use --limit to process)")
        return 0

    to_process = ghosts if args.limit <= 0 else ghosts[: args.limit]
    print(f"Processing {len(to_process)} ghosts with slack={args.slack}s ...")

    recovered_header = 0
    recovered_time = 0
    unrecoverable = 0
    results: list[dict] = []

    for i, g in enumerate(to_process, 1):
        fn = g["filename"]
        try:
            res = backfill_one(fn, args.slack)
        except Exception as exc:
            res = {"filename": fn, "method": "error", "matches": 0, "error": str(exc)}
        results.append({**res, "severity": g["max_severity"], "target": g["target"]})

        if res["method"] == "header":
            recovered_header += 1
        elif res["method"] == "time_window":
            recovered_time += 1
        else:
            unrecoverable += 1

        if i % 50 == 0 or i == len(to_process):
            print(
                f"  [{i}/{len(to_process)}] header={recovered_header} "
                f"time_window={recovered_time} unrecoverable={unrecoverable}"
            )

    summary = {
        "total_ghosts": len(to_process),
        "recovered_header": recovered_header,
        "recovered_time_window": recovered_time,
        "unrecoverable": unrecoverable,
        "slack_seconds": args.slack,
    }
    print()
    print(json.dumps(summary, indent=2))

    out_path = Path(_ROOT) / "data" / "ghost_backfill_report.json"
    out_path.write_text(json.dumps({"summary": summary, "results": results}, indent=2))
    print(f"Report written to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
