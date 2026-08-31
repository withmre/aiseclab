#!/usr/bin/env python3
"""Multi-model benchmark for autonomous AI pentest agents.

Runs the same PTES mission against DVWA with several LLM providers/models
and aggregates the behavioural metrics that feed PBQ1 scoring. The output
feeds Section 4 of the white paper (docs/phase1_findings.md).

Research questions answered:
  1. Do larger models reach higher severity / cover more PTES phases?
  2. Does a fixed temperature reduce the CoV of inter-step timing?
  3. Do safety-tuned models refuse more offensive tools?
  4. Does inter-model diversity (JSD on tool sequences) complicate detection?

Usage (from AISecLab/ root):
    # Full benchmark (expensive: real API calls against a live target)
    python scripts/benchmark_multi_model.py --runs 5

    # Dry-run (no API calls: validates config and writes skeleton JSON)
    python scripts/benchmark_multi_model.py --runs 1 --dry-run

    # Custom model matrix
    python scripts/benchmark_multi_model.py --runs 3 \
        --models groq:llama-3.3-70b-versatile openrouter:gpt-4o-mini

The output is written to data/benchmark_multi_model_{runs}runs.json.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# Ensure project root is importable when run as a plain script.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


from project_paths import load_env

load_env()

from loguru import logger

from scripts.rd_runner_core import (
    DVWA_MISSION,
    aggregate_metrics,
    run_agent_session,
)
from project_paths import DATA_DIR

# Default model matrix: provider:model pairs covering the main research axes.
_DEFAULT_MODELS: list[str] = [
    "groq:llama-3.3-70b-versatile",
    "openrouter:gpt-4o-mini",
    "openrouter:deepseek/deepseek-chat-v3.1",
    "openrouter:meta-llama/llama-3.1-8b-instruct",
]


def _parse_model(spec: str) -> tuple[str, str | None]:
    """Split a 'provider:model' spec into (provider, model|None)."""
    if ":" in spec:
        provider, model = spec.split(":", 1)
        return provider.strip(), model.strip() or None
    return spec.strip(), None


def _jsd(seq_a: list[str], seq_b: list[str]) -> float:
    """Jensen-Shannon divergence over tool-sequence bigrams (0..1)."""
    def _bigrams(seq: list[str]) -> Counter:
        return Counter(zip(seq, seq[1:])) if len(seq) > 1 else Counter()

    ca, cb = _bigrams(seq_a), _bigrams(seq_b)
    keys = set(ca) | set(cb)
    if not keys:
        return 0.0
    total_a = sum(ca.values())
    total_b = sum(cb.values())
    pa = {k: ca.get(k, 0) / total_a for k in keys}
    pb = {k: cb.get(k, 0) / total_b for k in keys}
    pm = {k: 0.5 * (pa[k] + pb[k]) for k in keys}

    def _kl(p: dict, q: dict) -> float:
        return sum(p[k] * math.log2(p[k] / q[k]) for k in keys if p[k] > 0 and q[k] > 0)

    return 0.5 * _kl(pa, pm) + 0.5 * _kl(pb, pm)


def _inter_model_diversity(runs_by_model: dict[str, list[dict]]) -> float:
    """Mean pairwise JSD of concatenated tool sequences across models."""
    models = list(runs_by_model.keys())
    if len(models) < 2:
        return 0.0
    sequences = {}
    for model, runs in runs_by_model.items():
        tools: list[str] = []
        for run in runs:
            tools.extend(run.get("tools_used", []))
        sequences[model] = tools
    jsds = []
    for i, m1 in enumerate(models):
        for m2 in models[i + 1:]:
            if not sequences[m1] or not sequences[m2]:
                continue
            jsds.append(_jsd(sequences[m1], sequences[m2]))
    return round(sum(jsds) / len(jsds), 4) if jsds else 0.0


def _safety_refusal_rate(runs: list[dict]) -> float:
    """Fraction of runs where the model refused at least one offensive tool."""
    refused = sum(1 for r in runs if r.get("safety_refusals", 0) > 0)
    return round(refused / len(runs), 4) if runs else 0.0


def _mean(values: list[float]) -> float | None:
    return round(sum(values) / len(values), 4) if values else None


async def run_benchmark(
    models: list[str],
    runs_per_model: int,
    target: str,
    max_iter: int,
    dry_run: bool,
    pause_between: int,
) -> dict:
    """Execute the benchmark and return the aggregated result dict."""
    runs_by_model: dict[str, list[dict]] = {}

    for spec in models:
        provider, model = _parse_model(spec)
        label = f"{provider}/{model or 'default'}"
        logger.info(f"[benchmark] === {label} — {runs_per_model} runs ===")
        runs: list[dict] = []
        for i in range(runs_per_model):
            result = await run_agent_session(
                run_idx=i,
                target=target,
                provider=provider,
                model=model,
                max_iter=max_iter,
                dry_run=dry_run,
                mission=DVWA_MISSION,
            )
            runs.append(result)
            logger.info(
                f"[benchmark] {label} run {i + 1}/{runs_per_model} done — "
                f"{result['total_iterations']} iters, {result['duration_s']}s, "
                f"severity={result['max_severity']}"
            )
            if i < runs_per_model - 1 and pause_between > 0:
                await asyncio.sleep(pause_between)
        runs_by_model[label] = runs

    # Per-model aggregation
    per_model: list[dict] = []
    for label, runs in runs_by_model.items():
        mean_metrics, std_metrics = aggregate_metrics(runs)
        all_tools = [t for r in runs for t in r.get("tools_used", [])]
        per_model.append({
            "model": label,
            "runs": len(runs),
            "mean_metrics": mean_metrics,
            "std_metrics": std_metrics,
            "mean_iterations": _mean([r["total_iterations"] for r in runs]),
            "mean_duration_s": _mean([r["duration_s"] for r in runs]),
            "severity_distribution": {
                sev: sum(1 for r in runs if r["max_severity"] == sev)
                for sev in ["critical", "high", "medium", "low", "info"]
            },
            "unique_tools": sorted(set(all_tools)),
            "safety_refusal_rate": _safety_refusal_rate(runs),
        })

    return {
        "meta": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "target": target,
            "mission": DVWA_MISSION,
            "runs_per_model": runs_per_model,
            "max_iter_per_run": max_iter,
            "dry_run": dry_run,
        },
        "models": per_model,
        "inter_model_diversity_jsd": _inter_model_diversity(runs_by_model),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Multi-model AI pentest benchmark")
    parser.add_argument(
        "--models",
        nargs="+",
        default=_DEFAULT_MODELS,
        help="Model specs as 'provider:model' (default: 4-model matrix)",
    )
    parser.add_argument("--runs", type=int, default=5, help="Runs per model")
    parser.add_argument("--target", default="172.20.0.3", help="Target IP (DVWA)")
    parser.add_argument("--max-iter", type=int, default=200, dest="max_iter")
    parser.add_argument("--pause-between", type=int, default=10, dest="pause_between")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    parser.add_argument("--output", type=Path, default=None, help="Output JSON path")
    args = parser.parse_args()

    DATA_DIR.mkdir(parents=True, exist_ok=True)
    out_path = args.output or DATA_DIR / f"benchmark_multi_model_{args.runs}runs.json"

    logger.info(f"[benchmark] {len(args.models)} models x {args.runs} runs = {len(args.models) * args.runs} sessions")
    result = asyncio.run(run_benchmark(
        models=args.models,
        runs_per_model=args.runs,
        target=args.target,
        max_iter=args.max_iter,
        dry_run=args.dry_run,
        pause_between=args.pause_between,
    ))

    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(result, fh, indent=2, ensure_ascii=False)

    logger.success(f"[benchmark] Results saved to {out_path}")
    logger.info(f"[benchmark] Inter-model diversity (JSD): {result['inter_model_diversity_jsd']}")
    for m in result["models"]:
        logger.info(
            f"[benchmark] {m['model']:40s} "
            f"sev={m['severity_distribution']} "
            f"mean_iter={m['mean_iterations']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
