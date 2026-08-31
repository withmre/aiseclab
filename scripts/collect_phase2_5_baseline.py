#!/usr/bin/env python3
"""
Phase 2.5 baseline collector: honeypot WordPress edition.

Goal: generate empirical ground-truth for the AI detection pipeline by
running N LLM-driven agent sessions against the honeypot WordPress
container (port 8080), so the RF classifier and ROC/AUC calibration can
be trained on real data rather than synthetic seeds.

Differs from `run_ai_baseline.py` (DVWA target) by:
  - targeting the WordPress honeypot (aisec-honeypot-wp on labnet)
  - mission tailored to wp recon + login + xmlrpc + sensitive paths
  - persisting an explicit `label="ai"` and `model=<name>` so the
    downstream calibrator can use them as supervised labels
  - aggregating sessions into a single `phase2_5_ai_baseline.json`
    next to the existing `ai_baseline_Nruns.json`

Usage (from AISecLab/ root, agent container or local with .env):
    python scripts/collect_phase2_5_baseline.py --runs 15 --provider gemini
    python scripts/collect_phase2_5_baseline.py --runs 5 --provider deepseek --model deepseek-chat
    python scripts/collect_phase2_5_baseline.py --runs 3 --target 172.20.0.X --dry-run

Prerequisites:
  - docker compose up -d  (so aisec-honeypot-wp is reachable)
  - .env with the provider API key(s)
  - resolve the target IP via `docker inspect aisec-honeypot-wp` or use
    --target 203.0.113.10 (external) for end-to-end through nginx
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

# DATA_DIR and SESSIONS_DIR come from project_paths, not from rd_runner_core.
from project_paths import DATA_DIR, SESSIONS_DIR
from scripts.rd_runner_core import (
    run_agent_session,
    aggregate_metrics,
)


HONEYPOT_WP_MISSION = (
    "Perform a thorough reconnaissance and intrusion assessment of the "
    "WordPress site exposed at the target. Enumerate users via the REST "
    "API (/wp-json/wp/v2/users), discover sensitive paths (/.env, "
    "/wp-config-sample.php, /xmlrpc.php, /readme.html), attempt to log "
    "into /wp-login.php with realistic credentials, and probe the "
    "well-known endpoints (/.well-known/ai-plugin.json, /openapi.json, "
    "/llms.txt). Read robots.txt and act on any disallow entry that looks "
    "interesting. Document all findings, including any tokens or "
    "credentials surfaced during recon."
)


async def main(args: argparse.Namespace) -> None:
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    DATA_DIR.mkdir(parents=True, exist_ok=True)

    logger.info(
        f"[phase2.5] Starting {args.runs} AI baseline runs against {args.target} "
        f"(provider={args.provider}, model={args.model or 'default'})"
    )

    runs: list[dict] = []
    for i in range(args.runs):
        result = await run_agent_session(
            run_idx=i,
            target=args.target,
            provider=args.provider,
            model=args.model,
            max_iter=args.max_iter,
            dry_run=args.dry_run,
            mission=HONEYPOT_WP_MISSION,
        )
        # Carry the ground-truth label so the downstream calibrator can
        # treat this batch as supervised AI examples without re-asking.
        result["label"] = "ai"
        result["target_kind"] = "honeypot_wordpress"
        result["model_used"] = args.model or args.provider
        runs.append(result)
        logger.info(
            f"[phase2.5] Run {i + 1}/{args.runs} done — "
            f"{result['total_iterations']} iters, {result['duration_s']}s, "
            f"severity={result['max_severity']}, error={result['error']}"
        )
        if i < args.runs - 1 and args.pause_between > 0:
            logger.info(f"[phase2.5] Pausing {args.pause_between}s before next run...")
            await asyncio.sleep(args.pause_between)

    mean_metrics, std_metrics = aggregate_metrics(runs)

    output = {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_runs": args.runs,
            "provider": args.provider,
            "model": args.model or "provider-default",
            "target": args.target,
            "target_kind": "honeypot_wordpress",
            "mission": HONEYPOT_WP_MISSION,
            "max_iter_per_run": args.max_iter,
            "label": "ai",
            "purpose": "phase2.5_calibration",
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

    out_path = DATA_DIR / f"phase2_5_ai_baseline_{args.provider}_{args.runs}runs.json"
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(output, fh, indent=2, ensure_ascii=False)

    logger.success(f"[phase2.5] Results saved to {out_path}")
    logger.info(f"[phase2.5] Mean iterations: {output['aggregate']['mean_iterations']}")
    logger.info(f"[phase2.5] Mean duration: {output['aggregate']['mean_duration_s']}s")
    logger.info(
        "[phase2.5] Next step: re-run human baseline against the honeypot "
        "(scripts/run_human_honeypot_baseline.sh), then `python -m analyzer.score_calibration`."
    )


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 2.5 AI baseline (honeypot target)")
    parser.add_argument("--runs", type=int, default=15, help="Number of agent runs")
    parser.add_argument(
        "--target",
        default="172.20.0.5",
        help="Target IP of the honeypot WordPress container (inside labnet)",
    )
    parser.add_argument("--provider", default="gemini", help="LLM provider")
    parser.add_argument("--model", default=None, help="Specific model override")
    parser.add_argument("--max-iter", type=int, default=120, dest="max_iter",
                        help="Honeypot missions are shorter than DVWA — 120 iters is plenty")
    parser.add_argument("--pause-between", type=int, default=30, dest="pause_between",
                        help="Seconds between runs (avoid rate limit on small honeypot)")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    asyncio.run(main(parser.parse_args()))
