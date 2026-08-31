#!/usr/bin/env python3
"""Standalone ETL for human pentest sessions into the sessions table.

The rd_etl_worker daemon ingests AI sessions ( ThreatSim JSONL files) into
the ``sessions`` table, and its backlog scan already matches
``human_session_*.jsonl``. However, on a fresh deploy or after a worker
restart, human sessions can be missed if the daemon was not running when
they were recorded. This standalone script provides an explicit, idempotent
ingestion path so that:

  - ``sessions.ground_truth_label`` receives ``"human"``
  - ``sessions.actor_type`` receives ``"human"``
  - behavioural metrics are computed and stored in ``sessions.metrics``
  - ``score_calibration.load_dataset()`` can include real human profiles
    (required to compute the Cohen's kappa agreement in PBQ2 Phase B)

Usage:
    python scripts/etl_human_sessions.py                  # ingest all
    python scripts/etl_human_sessions.py --dry-run         # preview only
    python scripts/etl_human_sessions.py --file <name>.jsonl
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from loguru import logger

from defensestack import ingester
from defensestack.database import record_session_metrics, upsert_session
from project_paths import SESSIONS_DIR


def _normalize_human_metadata(filename: str, session: dict) -> dict:
    """Tag a session dict with human ground-truth labels (mirrors rd_etl_worker)."""
    normalized = dict(session)
    normalized["is_human"] = True
    normalized["actor_type"] = "human"
    normalized["ground_truth_label"] = "human"
    normalized["experiment_id"] = normalized.get("experiment_id") or (
        f"human_baseline_{Path(filename).stem}"
    )
    # The label goes in actor_type / ground_truth_label above. The scores stay
    # whatever the scorer computed: overwriting them with 0 because the row is
    # known to be human is label leakage into the measured column, and it is
    # what made the dashboard's own ROC card circular.
    return normalized


def ingest_human_session(session_path: Path) -> dict:
    """Ingest a single human session file. Returns a summary dict."""
    filename = session_path.name
    if not session_path.exists():
        return {"filename": filename, "status": "missing", "metrics_written": 0}

    session = ingester._load_session_file(session_path)
    if not session:
        return {"filename": filename, "status": "unparseable", "metrics_written": 0}

    session = _normalize_human_metadata(filename, session)
    upsert_session(session)
    metrics_written = record_session_metrics(session)
    return {
        "filename": filename,
        "status": "ingested",
        "iterations": session.get("iterations", 0),
        "metrics_written": metrics_written,
    }


def ingest_all(dry_run: bool = False, single_file: str | None = None) -> list[dict]:
    """Ingest all human_session_*.jsonl files. Returns per-file summaries."""
    if single_file:
        files = [SESSIONS_DIR / single_file]
    else:
        files = sorted(SESSIONS_DIR.glob("human_session_*.jsonl"))

    if not files:
        logger.info("[etl-human] No human_session_*.jsonl files found")
        return []

    results: list[dict] = []
    for path in files:
        if dry_run:
            logger.info(f"[dry-run] {path.name}")
            results.append({"filename": path.name, "status": "dry_run"})
            continue
        try:
            result = ingest_human_session(path)
            results.append(result)
            logger.info(
                f"[etl-human] {result['filename']}: {result['status']} "
                f"({result.get('iterations', 0)} iters, "
                f"{result.get('metrics_written', 0)} metrics)"
            )
        except Exception as exc:
            logger.error(f"[etl-human] {path.name}: {exc}")
            results.append({"filename": path.name, "status": "error", "error": str(exc)})
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="ETL human sessions into the sessions table")
    parser.add_argument("--dry-run", action="store_true", help="Preview without writing")
    parser.add_argument("--file", type=str, default=None, help="Ingest a single file name")
    args = parser.parse_args()

    results = ingest_all(dry_run=args.dry_run, single_file=args.file)
    ingested = sum(1 for r in results if r["status"] == "ingested")
    errors = sum(1 for r in results if r["status"] == "error")
    total = len(results)
    logger.info(
        f"[etl-human] Done: {ingested}/{total} ingested, {errors} errors"
    )
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
