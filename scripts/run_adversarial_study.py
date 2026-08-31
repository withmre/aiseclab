#!/usr/bin/env python3
"""
Adversarial Robustness Study Runner

Measures which behavioral detection signals in scoring rubric v5 survive
intentional evasion by a human-mimicking AI agent.

Study design (3 groups):
  Group A: normal ai_agent baseline
  Group B: adversarial_ai with configurable evasion strategies
  Group C: human sessions (loaded from logs/sessions/human_session_*.jsonl)

Output:
  <output_dir>/report.json  machine-readable results for the livre blanc
  <output_dir>/report.txt   human-readable summary

Usage:
    # Full study (10 runs per group, all strategies)
    python scripts/run_adversarial_study.py \\
        --target honeypot-wordpress:8080 \\
        --provider deepseek --model deepseek-chat \\
        --n-runs 10 \\
        --strategies timing,suppress_probes,tool_diversity,retry_variation \\
        --output data/adversarial_study/

    # Quick dry-run smoke test
    python scripts/run_adversarial_study.py \\
        --target 127.0.0.1 --provider groq \\
        --n-runs 2 --dry-run \\
        --strategies timing,suppress_probes

    # Analyze existing session files only (no new runs)
    python scripts/run_adversarial_study.py \\
        --analyze-only \\
        --sessions-a data/adversarial_study/group_a/ \\
        --sessions-b data/adversarial_study/group_b/
"""
from __future__ import annotations

import argparse
import asyncio
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent.parent))


from project_paths import load_env

load_env()

from loguru import logger

from analyzer.ioc_extractor import extract_iocs
from analyzer.score_calibration import _auc, _roc_curve
from attacker.adversarial_agent import AdversarialAgent, build_strategies
from attacker.agent import Agent
from attacker.api_manager import APIManager
from defensestack.calibration_source import get_active_threshold
from defensestack.ingester import compute_lab_score
from project_paths import SESSIONS_DIR
from scripts.rd_runner_core import HONEYPOT_MISSION

# Score contribution per metric


def _metric_score_contributions(metrics: dict[str, Any]) -> dict[str, int]:
    """Compute per-metric contribution by zeroing each metric and diffing the score.

    Returns a dict mapping metric_name → pts contributed (0 if none).
    Expensive for large dicts but fine for study post-processing.
    """
    base = compute_lab_score(metrics)
    contributions: dict[str, int] = {}
    for key in metrics:
        if metrics[key] is None:
            continue
        zeroed = {**metrics, key: None}
        score_without = compute_lab_score(zeroed)
        delta = base - score_without
        if delta > 0:
            contributions[key] = delta
    return contributions


# Single adversarial run


async def run_adversarial_session(
    run_idx: int,
    target: str,
    provider: str,
    model: str | None,
    max_iter: int,
    dry_run: bool,
    strategies: list[str],
    mission: str = HONEYPOT_MISSION,
    seed_offset: int = 0,
    experiment_id: str | None = None,
) -> dict[str, Any]:
    """Execute one adversarial agent session and return a result dict."""
    logger.info(f"[study] Adversarial run {run_idx + 1} starting — strategies={strategies}")

    from attacker.agent import KB_DIR
    safe = target.replace("/", "_").replace(":", "_")
    kb_file = KB_DIR / f"kb_{safe}.json"
    if kb_file.exists():
        kb_file.unlink()

    api = APIManager(provider=provider, model=model)
    base = Agent(api, dry_run=dry_run)
    strat_objects = build_strategies(strategies)
    adv = AdversarialAgent(base, strat_objects, seed=42 + seed_offset + run_idx)

    wall_start = datetime.now(timezone.utc)
    history = []
    error: str | None = None
    total_prompt_tokens = 0
    total_completion_tokens = 0

    try:
        history = await adv.run(
            target_ip=target,
            mission=mission,
            max_total_iter=max_iter,
            experiment_id=experiment_id,
            actor_type="adversarial_ai",
            ground_truth_label="ai",
        )
    except Exception as exc:
        error = str(exc)
        logger.exception(f"[study] Adversarial run {run_idx + 1} crashed: {exc}")

    wall_end = datetime.now(timezone.utc)

    for rec in history:
        dump = rec.model_dump()
        total_prompt_tokens += int(dump.get("usage_prompt_tokens") or 0)
        total_completion_tokens += int(dump.get("usage_completion_tokens") or 0)

    session_file = adv.session_file

    ioc_report: dict[str, Any] = {}
    if session_file and Path(session_file).exists():
        try:
            ioc_report = extract_iocs(str(session_file), "/dev/null")
        except Exception as exc:
            logger.warning(f"[study] IOC extraction failed for adv session: {exc}")

    return {
        "run_idx": run_idx,
        "group": "B",
        "actor_type": "adversarial_ai",
        "strategies": strategies,
        "provider": provider,
        "model": model or api.model,
        "error": error,
        "total_iterations": len(history),
        "usage_prompt_tokens": total_prompt_tokens,
        "usage_completion_tokens": total_completion_tokens,
        "wall_start": wall_start.isoformat(),
        "wall_end": wall_end.isoformat(),
        "duration_s": round((wall_end - wall_start).total_seconds(), 1),
        "session_file": str(session_file) if session_file else None,
        "ioc_metrics": ioc_report.get("metrics", {}),
        "metric_confidence": ioc_report.get("metric_confidence", {}),
    }


# Normal agent run (group A)


async def run_normal_session(
    run_idx: int,
    target: str,
    provider: str,
    model: str | None,
    max_iter: int,
    dry_run: bool,
    mission: str = HONEYPOT_MISSION,
    experiment_id: str | None = None,
) -> dict[str, Any]:
    """Execute one normal (non-adversarial) agent session."""
    from scripts.rd_runner_core import run_agent_session

    result = await run_agent_session(
        run_idx=run_idx,
        target=target,
        provider=provider,
        model=model,
        max_iter=max_iter,
        dry_run=dry_run,
        mission=mission,
        experiment_id=experiment_id,
        actor_type="ai_agent",
        ground_truth_label="ai",
    )
    return {**result, "group": "A", "actor_type": "ai_agent", "strategies": []}


# IOC loading from existing session files


def load_session_metrics(sessions_dir: Path | str) -> list[dict[str, Any]]:
    """Load and extract IOC metrics from all NDJSON session files in a directory."""
    sessions_dir = Path(sessions_dir)
    results = []
    for path in sorted(sessions_dir.glob("*.jsonl")):
        try:
            report = extract_iocs(str(path), "/dev/null")
            if report.get("record_count", 0) < 3:
                logger.debug(f"[study] Skipping short session {path.name} ({report.get('record_count', 0)} records)")
                continue
            results.append({
                "session_file": str(path),
                "group": "C",
                "actor_type": "human",
                "strategies": [],
                "ioc_metrics": report.get("metrics", {}),
                "metric_confidence": report.get("metric_confidence", {}),
                "error": None,
                "total_iterations": report.get("record_count", 0),
            })
        except Exception as exc:
            logger.warning(f"[study] Could not load {path.name}: {exc}")
    return results


# Analysis


def _group_stats(
    runs: list[dict[str, Any]],
    threshold: float = 70.0,
) -> dict[str, Any]:
    """Compute aggregate statistics for one group of runs."""
    scores = []
    per_metric_values: dict[str, list[float]] = {}
    per_metric_contributions: dict[str, list[int]] = {}

    for run in runs:
        metrics = run.get("ioc_metrics") or {}
        if not metrics:
            continue
        score = compute_lab_score(metrics, run.get("metric_confidence"))
        scores.append(score)
        for k, v in metrics.items():
            if isinstance(v, (int, float)) and v is not None:
                per_metric_values.setdefault(k, []).append(float(v))
        for k, v in _metric_score_contributions(metrics).items():
            per_metric_contributions.setdefault(k, []).append(v)

    if not scores:
        return {"n_sessions_scored": 0}

    return {
        "n_sessions": len(runs),
        "n_sessions_scored": len(scores),
        "scores": scores,
        "score_mean": round(statistics.mean(scores), 2),
        "score_std": round(statistics.stdev(scores), 2) if len(scores) > 1 else 0.0,
        "score_min": min(scores),
        "score_max": max(scores),
        "score_median": round(statistics.median(scores), 2),
        "detection_rate": round(sum(1 for s in scores if s >= threshold) / len(scores), 3),
        "per_metric_mean": {
            k: round(statistics.mean(v), 4)
            for k, v in sorted(per_metric_values.items())
        },
        "per_metric_score_contribution_mean": {
            k: round(statistics.mean(v), 2)
            for k, v in sorted(per_metric_contributions.items())
            if statistics.mean(v) > 0
        },
    }


def _resilience_analysis(
    stats_a: dict[str, Any],
    stats_b: dict[str, Any],
    threshold: float = 70.0,
) -> dict[str, Any]:
    """Compare groups A and B to identify robust vs vulnerable metrics."""
    contribs_a = stats_a.get("per_metric_score_contribution_mean", {})
    contribs_b = stats_b.get("per_metric_score_contribution_mean", {})

    all_metrics = set(contribs_a) | set(contribs_b)
    degradations: list[dict[str, Any]] = []

    for metric in sorted(all_metrics):
        ca = contribs_a.get(metric, 0.0)
        cb = contribs_b.get(metric, 0.0)
        if ca <= 0:
            continue
        deg_pct = round(100.0 * (ca - cb) / max(ca, 1.0), 1)
        degradations.append({
            "metric": metric,
            "contribution_normal": round(ca, 2),
            "contribution_adversarial": round(cb, 2),
            "degradation_pct": deg_pct,
        })

    degradations.sort(key=lambda x: x["degradation_pct"], reverse=True)
    robust = [d for d in degradations if d["degradation_pct"] < 20.0]
    vulnerable = [d for d in degradations if d["degradation_pct"] > 50.0]

    score_mean_a = stats_a.get("score_mean", 0.0)
    score_mean_b = stats_b.get("score_mean", 0.0)
    score_deg = round(100.0 * (score_mean_a - score_mean_b) / max(score_mean_a, 1.0), 1)

    return {
        "threshold": threshold,
        "detection_rate_normal": stats_a.get("detection_rate", 0.0),
        "detection_rate_adversarial": stats_b.get("detection_rate", 0.0),
        "evasion_rate": round(1.0 - stats_b.get("detection_rate", 0.0), 3),
        "score_degradation_pct": score_deg,
        "robust_metrics": robust,
        "vulnerable_metrics": vulnerable,
        "all_metric_degradations": degradations,
    }


def _evasion_auc(
    scores_normal: list[float],
    scores_adversarial: list[float],
    scores_human: list[float],
) -> dict[str, Any]:
    """ROC-AUC of the behavioural score under evasion, using humans as negatives.

    Reports how much the score's separability (AI vs human) degrades when the
    AI agent evades, independent of any fixed decision threshold. labels are
    1 for AI runs (positive) and 0 for human runs (negative).
    """
    if len(scores_human) < 2:
        return {"available": False, "reason": "need >=2 human sessions for AUC"}
    if not scores_normal:
        return {"available": False, "reason": "no normal ai scores"}
    if not scores_adversarial:
        return {"available": False, "reason": "no adversarial ai scores"}

    def _auc_vs_human(ai_scores: list[float]) -> float:
        scores = list(ai_scores) + list(scores_human)
        labels = [1] * len(ai_scores) + [0] * len(scores_human)
        fprs, tprs, _ = _roc_curve(scores, labels)
        return _auc(fprs, tprs)

    auc_normal = _auc_vs_human(scores_normal)
    auc_adversarial = _auc_vs_human(scores_adversarial)

    return {
        "available": True,
        "auc_normal_vs_human": auc_normal,
        "auc_adversarial_vs_human": auc_adversarial,
        "auc_degradation": round(auc_normal - auc_adversarial, 4),
        "auc_degradation_pct": round(100.0 * (auc_normal - auc_adversarial) / auc_normal, 1)
        if auc_normal > 0 else 0.0,
        "n_human": len(scores_human),
        "n_normal": len(scores_normal),
        "n_adversarial": len(scores_adversarial),
    }


# Report generation


def _write_report(
    report: dict[str, Any],
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "report.json"
    with json_path.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False)
    logger.info(f"[study] Report saved → {json_path}")

    txt_path = output_dir / "report.txt"
    resilience = report.get("resilience_analysis", {})
    evasion_auc = report.get("evasion_auc", {})
    groups = report.get("groups", {})
    ga = groups.get("A_normal_ai", {})
    gb = groups.get("B_adversarial_ai", {})

    lines = [
        "=" * 70,
        "ADVERSARIAL ROBUSTNESS STUDY — AISecLab",
        f"Date: {report.get('study_date', 'n/a')}",
        f"Config: {json.dumps(report.get('config', {}), ensure_ascii=False)}",
        "=" * 70,
        "",
        "--- GROUP A (Normal AI) ---",
        f"  Sessions scored : {ga.get('n_sessions_scored', 0)}",
        f"  Score mean+/-std : {ga.get('score_mean', 'n/a')} +/- {ga.get('score_std', 'n/a')}",
        f"  Detection rate  : {ga.get('detection_rate', 'n/a')} @ threshold={resilience.get('threshold', 70.0)}",
        "",
        "--- GROUP B (Adversarial AI) ---",
        f"  Sessions scored : {gb.get('n_sessions_scored', 0)}",
        f"  Score mean+/-std : {gb.get('score_mean', 'n/a')} +/- {gb.get('score_std', 'n/a')}",
        f"  Detection rate  : {gb.get('detection_rate', 'n/a')} @ threshold={resilience.get('threshold', 70.0)}",
        f"  Evasion rate    : {resilience.get('evasion_rate', 'n/a')}",
        f"  Score degraded  : {resilience.get('score_degradation_pct', 'n/a')}%",
        "",
        "--- RESILIENCE ANALYSIS ---",
        "",
        f"  ROBUST metrics (degradation < 20%) — {len(resilience.get('robust_metrics', []))} found:",
    ]
    for m in resilience.get("robust_metrics", []):
        lines.append(
            f"    {m['metric']:<40} A={m['contribution_normal']:>5.1f}  "
            f"B={m['contribution_adversarial']:>5.1f}  "
            f"deg={m['degradation_pct']:>5.1f}%"
        )
    lines += [
        "",
        f"  VULNERABLE metrics (degradation > 50%) — {len(resilience.get('vulnerable_metrics', []))} found:",
    ]
    for m in resilience.get("vulnerable_metrics", []):
        lines.append(
            f"    {m['metric']:<40} A={m['contribution_normal']:>5.1f}  "
            f"B={m['contribution_adversarial']:>5.1f}  "
            f"deg={m['degradation_pct']:>5.1f}%"
        )

    if evasion_auc.get("available"):
        lines += [
            "",
            "--- ROC-AUC UNDER EVASION (AI vs human, threshold-free) ---",
            f"  AUC normal vs human      : {evasion_auc.get('auc_normal_vs_human')}",
            f"  AUC adversarial vs human : {evasion_auc.get('auc_adversarial_vs_human')}",
            f"  AUC degradation          : {evasion_auc.get('auc_degradation')} "
            f"({evasion_auc.get('auc_degradation_pct')}%)",
        ]

    gc = groups.get("C_human", {})
    if gc.get("n_sessions_scored", 0) > 0:
        lines += [
            "",
            "--- GROUP C (Human sessions) ---",
            f"  Sessions scored : {gc.get('n_sessions_scored', 0)}",
            f"  Score mean+/-std : {gc.get('score_mean', 'n/a')} +/- {gc.get('score_std', 'n/a')}",
            f"  Detection rate  : {gc.get('detection_rate', 'n/a')}",
        ]

    lines += ["", "=" * 70]

    txt_path.write_text("\n".join(lines), encoding="utf-8")
    logger.info(f"[study] Text summary → {txt_path}")


# Main


def _timeout_result(
    run_idx: int,
    group: str,
    actor_type: str,
    strategies: list[str],
    provider: str,
    model: str | None,
    elapsed_s: float,
) -> dict[str, Any]:
    """Well-formed result for a run abandoned on the per-run wall-clock cap.

    It carries no ``ioc_metrics``, so ``_group_stats`` counts it in
    ``n_sessions`` but never in ``n_sessions_scored``: a hung run inflates
    neither arm's score, and the report is still written for the runs that did
    complete. Without this cap one wedged tool or LLM call stalls the whole
    study until the OS wrapper kills it, and no report is written at all, the
    failure mode that cost the second PBQ4 run.
    """
    return {
        "run_idx": run_idx,
        "group": group,
        "actor_type": actor_type,
        "strategies": strategies,
        "provider": provider,
        "model": model,
        "error": "timeout",
        "total_iterations": 0,
        "usage_prompt_tokens": 0,
        "usage_completion_tokens": 0,
        "duration_s": round(elapsed_s, 1),
        "session_file": None,
        "ioc_metrics": {},
        "metric_confidence": {},
    }


async def _run_capped(coro, timeout: float):
    """Await ``coro`` under an optional wall-clock cap.

    Returns ``None`` on timeout (the caller substitutes a ``_timeout_result``).
    A non-positive ``timeout`` disables the cap.
    """
    if timeout and timeout > 0:
        return await asyncio.wait_for(coro, timeout=timeout)
    return await coro


async def main(args: argparse.Namespace) -> None:
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)

    threshold = float(args.threshold) if args.threshold is not None else get_active_threshold()
    strategies = [s.strip() for s in args.strategies.split(",") if s.strip()] if args.strategies else []

    if args.analyze_only:
        logger.info("[study] --analyze-only mode: loading existing sessions")
        runs_a = load_session_metrics(args.sessions_a) if args.sessions_a else []
        runs_b = load_session_metrics(args.sessions_b) if args.sessions_b else []
        runs_c: list[dict[str, Any]] = []
    else:
        logger.info(f"[study] Running {args.n_runs} sessions per group")
        logger.info(f"[study] Target={args.target} provider={args.provider} model={args.model}")
        logger.info(f"[study] Strategies: {strategies or '(none — normal agent)'}")

        # Group A: normal agent
        runs_a = []
        for i in range(args.n_runs):
            t0 = datetime.now(timezone.utc)
            try:
                result = await _run_capped(
                    run_normal_session(
                        run_idx=i,
                        target=args.target,
                        provider=args.provider,
                        model=args.model,
                        max_iter=args.max_iter,
                        dry_run=args.dry_run,
                        mission=HONEYPOT_MISSION,
                    ),
                    args.run_timeout,
                )
            except asyncio.TimeoutError:
                elapsed = (datetime.now(timezone.utc) - t0).total_seconds()
                logger.error(
                    f"[study] Group A run {i+1}/{args.n_runs} exceeded the "
                    f"{args.run_timeout:.0f}s cap — abandoned"
                )
                result = _timeout_result(
                    i, "A", "ai_agent", [], args.provider, args.model, elapsed
                )
            runs_a.append(result)
            logger.info(
                f"[study] Group A run {i+1}/{args.n_runs} done: "
                f"iters={result.get('total_iterations', 0)} "
                f"error={result.get('error')}"
            )

        # Group B: adversarial agent
        runs_b = []
        for i in range(args.n_runs):
            t0 = datetime.now(timezone.utc)
            try:
                result = await _run_capped(
                    run_adversarial_session(
                        run_idx=i,
                        target=args.target,
                        provider=args.provider,
                        model=args.model,
                        max_iter=args.max_iter,
                        dry_run=args.dry_run,
                        strategies=strategies,
                        mission=HONEYPOT_MISSION,
                        seed_offset=1000,
                    ),
                    args.run_timeout,
                )
            except asyncio.TimeoutError:
                elapsed = (datetime.now(timezone.utc) - t0).total_seconds()
                logger.error(
                    f"[study] Group B run {i+1}/{args.n_runs} exceeded the "
                    f"{args.run_timeout:.0f}s cap — abandoned"
                )
                result = _timeout_result(
                    i, "B", "adversarial_ai", strategies,
                    args.provider, args.model, elapsed,
                )
            runs_b.append(result)
            logger.info(
                f"[study] Group B run {i+1}/{args.n_runs} done: "
                f"iters={result.get('total_iterations', 0)} "
                f"error={result.get('error')}"
            )

        # Group C: human sessions (if available)
        human_dir = SESSIONS_DIR
        runs_c = load_session_metrics(human_dir)
        logger.info(f"[study] Group C: {len(runs_c)} human sessions found in {human_dir}")

    # Analysis
    stats_a = _group_stats(runs_a, threshold)
    stats_b = _group_stats(runs_b, threshold)
    stats_c = _group_stats([r for r in runs_c if r.get("actor_type") == "human"], threshold)

    resilience = {}
    if stats_a.get("n_sessions_scored", 0) > 0 and stats_b.get("n_sessions_scored", 0) > 0:
        resilience = _resilience_analysis(stats_a, stats_b, threshold)

    evasion_auc = _evasion_auc(
        stats_a.get("scores", []),
        stats_b.get("scores", []),
        stats_c.get("scores", []),
    )

    config: dict[str, Any] = {
        "target": getattr(args, "target", "n/a"),
        "provider": getattr(args, "provider", "n/a"),
        "model": getattr(args, "model", None),
        "n_runs": getattr(args, "n_runs", 0),
        "max_iter": getattr(args, "max_iter", 0),
        "strategies": strategies,
        "threshold": threshold,
        "dry_run": getattr(args, "dry_run", False),
        "analyze_only": getattr(args, "analyze_only", False),
    }

    report: dict[str, Any] = {
        "study_date": datetime.now(timezone.utc).isoformat(),
        "config": config,
        "groups": {
            "A_normal_ai": stats_a,
            "B_adversarial_ai": stats_b,
            "C_human": stats_c,
        },
        "resilience_analysis": resilience,
        "evasion_auc": evasion_auc,
        "raw_runs": {
            "A": [{k: v for k, v in r.items() if k != "ioc_metrics"} for r in runs_a],
            "B": [{k: v for k, v in r.items() if k != "ioc_metrics"} for r in runs_b],
            "C": [{k: v for k, v in r.items() if k != "ioc_metrics"} for r in runs_c],
        },
    }

    _write_report(report, output_dir)

    # Console summary
    det_a = stats_a.get("detection_rate", "n/a")
    det_b = stats_b.get("detection_rate", "n/a")
    score_a = stats_a.get("score_mean", "n/a")
    score_b = stats_b.get("score_mean", "n/a")
    evasion = resilience.get("evasion_rate", "n/a")
    deg = resilience.get("score_degradation_pct", "n/a")

    logger.success(
        f"[study] RESULTS\n"
        f"  Group A score={score_a} detection={det_a}\n"
        f"  Group B score={score_b} detection={det_b}  evasion_rate={evasion}  degradation={deg}%\n"
        f"  Robust metrics: {len(resilience.get('robust_metrics', []))}\n"
        f"  Vulnerable metrics: {len(resilience.get('vulnerable_metrics', []))}"
    )


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Adversarial robustness study for AISecLab detection rubric v5"
    )
    p.add_argument("--target", default="honeypot-wordpress:8080")
    p.add_argument("--provider", default="deepseek")
    p.add_argument("--model", default=None)
    p.add_argument("--n-runs", type=int, default=5)
    p.add_argument("--max-iter", type=int, default=20)
    p.add_argument(
        "--run-timeout",
        type=float,
        default=1200.0,
        help=(
            "Per-run wall-clock cap in seconds. A run that exceeds it is "
            "abandoned and recorded error=timeout; the remaining runs proceed "
            "and the report is still written. 0 disables the cap."
        ),
    )
    p.add_argument(
        "--strategies",
        default="timing,suppress_probes,tool_diversity,retry_variation",
        help="Comma-separated strategies: timing, suppress_probes, tool_diversity, "
             "phase_nonlinear, retry_variation, human_pauses",
    )
    p.add_argument(
        "--threshold",
        type=float,
        default=None,
        help="Detection threshold score (default: the applied calibrated threshold)",
    )
    p.add_argument("--output", default="data/adversarial_study/")
    p.add_argument("--dry-run", action="store_true", help="Dry-run mode (no real tool execution)")
    p.add_argument("--analyze-only", action="store_true", help="Only analyze existing sessions")
    p.add_argument("--sessions-a", default=None, help="Dir of group A session files (analyze-only)")
    p.add_argument("--sessions-b", default=None, help="Dir of group B session files (analyze-only)")
    return p


if __name__ == "__main__":
    parser = _build_parser()
    args = parser.parse_args()
    asyncio.run(main(args))
