"""Build the global identity-correlation clusters (cross-IP actor grouping).

Runs the same pass as the in-process `ident-bg` daemon, but on demand: ingest
new records from the honeypot ndjson + detection_logs + JA4 into
`identity_observations`, then fully re-cluster into `identity_clusters` /
`identity_cluster_members`. Safe to run repeatedly (idempotent).

Usage:
    PYTHONPATH=. python scripts/build_identity_clusters.py [--full] [--window-days 30]

  --full          reset the ingest watermark and rescan from the start of the
                  ndjson / detection_logs / JA4 tables (bounded by --window-days).
  --window-days   ignore records older than this many days (default 30).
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

from defensestack import database  # noqa: E402
from defensestack.identity_correlator import refresh_identity_clusters  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Build global identity clusters.")
    parser.add_argument("--full", action="store_true",
                        help="Reset the watermark and rescan from scratch.")
    parser.add_argument("--window-days", type=int, default=30,
                        help="Ignore records older than N days (default 30).")
    args = parser.parse_args()

    database.init_db()
    summary = refresh_identity_clusters(window_days=max(1, args.window_days),
                                        full=args.full)
    print(json.dumps(summary, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
