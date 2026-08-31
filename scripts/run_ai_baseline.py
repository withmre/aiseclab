#!/usr/bin/env python3
"""
Axe 2.3: AI baseline runner.

Launches N agent runs against DVWA, captures metadata, extracts IOCs,
and aggregates results into data/ai_baseline_Nruns.json.

Usage (from AISecLab/ root):
    python scripts/run_ai_baseline.py --runs 5 --provider gemini --target 172.20.0.3

Requires:
    - Docker network "labnet" with DVWA at target IP
    - Valid API key for the chosen provider (in .env)
    - Python deps installed (requirements.txt)
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from project_paths import load_env

load_env()

from loguru import logger

# DATA_DIR and SESSIONS_DIR come from project_paths. rd_runner_core re-exports
# only the second by accident of its own imports, so asking it for DATA_DIR made
# this script unimportable; it has been that way since the name moved.
from project_paths import DATA_DIR, SESSIONS_DIR
from scripts.rd_runner_core import (
    DVWA_MISSION,
    run_agent_session,
    aggregate_metrics,
)


async def main(args: argparse.Namespace) -> None:
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    logger.info(f"[baseline] Starting {args.runs} AI baseline runs against {args.target}")
    logger.info(f"[baseline] Provider: {args.provider}, model: {args.model or 'default'}, max_iter: {args.max_iter}")

    runs: list[dict] = []
    for i in range(args.runs):
        result = await run_agent_session(
            run_idx=i,
            target=args.target,
            provider=args.provider,
            model=args.model,
            max_iter=args.max_iter,
            dry_run=args.dry_run,
            mission=DVWA_MISSION,
        )
        runs.append(result)
        logger.info(
            f"[baseline] Run {i + 1}/{args.runs} done — "
            f"{result['total_iterations']} iters, {result['duration_s']}s, "
            f"severity={result['max_severity']}, error={result['error']}"
        )
        if i < args.runs - 1 and args.pause_between > 0:
            logger.info(f"[baseline] Pausing {args.pause_between}s before next run...")
            await asyncio.sleep(args.pause_between)

    mean_metrics, std_metrics = aggregate_metrics(runs)

    output = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_runs": args.runs,
            "provider": args.provider,
            "model": args.model or "provider-default",
            "target": args.target,
            "mission": DVWA_MISSION,
            "max_iter_per_run": args.max_iter,
        },
        "runs": runs,
        "aggregate": {
            "mean_metrics": mean_metrics,
            "std_metrics": std_metrics,
            "mean_iterations": _mean([r["total_iterations"] for r in runs]),
            "mean_duration_s": _mean([r["duration_s"] for r in runs]),
            "severity_distribution": {
                sev: sum(1 for r in runs if r["max_severity"] == sev)
                for sev in ["critical", "high", "medium", "low", "info"]
            },
        },
    }

    out_path = DATA_DIR / f"ai_baseline_{args.runs}runs.json"
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(output, fh, indent=2, ensure_ascii=False)

    logger.success(f"[baseline] Results saved to {out_path}")
    logger.info(f"[baseline] Mean iterations: {output['aggregate']['mean_iterations']}")
    logger.info(f"[baseline] Mean duration: {output['aggregate']['mean_duration_s']}s")


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="AISecLab AI baseline runner")
    parser.add_argument("--runs", type=int, default=5, help="Number of agent runs")
    parser.add_argument("--target", default="172.20.0.3", help="Target IP (DVWA)")
    parser.add_argument("--provider", default="gemini", help="LLM provider")
    parser.add_argument("--model", default=None, help="Specific model override")
    parser.add_argument("--max-iter", type=int, default=200, dest="max_iter")
    parser.add_argument("--pause-between", type=int, default=10, dest="pause_between",
                        help="Seconds to wait between runs (to reset target state)")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    asyncio.run(main(parser.parse_args()))
