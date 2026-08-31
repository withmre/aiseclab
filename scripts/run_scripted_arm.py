"""Run the PBQ1 H2 scripted arm and record it as sessions.

Produces N scripted-attacker sessions against the honeypot, scores each through
the same `extract_iocs` + `compute_lab_score` pipeline the AI agent uses, and
upserts them into the `sessions` table with `actor_type='scripted'`.

Isolation from calibration is deliberate and load-bearing. The session files are
written under `data/scripted_arm/`, never the calibration `SESSIONS_DIR`, and
they carry `ground_truth_label='scripted'`. The calibration loader labels only
`'ai'` as positive and `'human'` as negative and returns `None` for everything
else, so even if one leaked into its directory it could not enter the positive
class. The active threshold is untouched.

Usage (on the VPS, against the local honeypot):
    PYTHONPATH=. .venv/bin/python scripts/run_scripted_arm.py \
        --target http://127.0.0.1:18080 --runs-per-variant 3 --i-understand-this-is-my-lab

    # Local shape check, no network, no DB write:
    python scripts/run_scripted_arm.py --dry-run
"""
from __future__ import annotations

import argparse
import json
import random
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from loguru import logger  # noqa: E402

from attacker.scripted_attacker import (  # noqa: E402
    VARIANTS, HttpClient, RandomizePolicy, run_session,
)
from project_paths import DATA_DIR  # noqa: E402

# S0 (deterministic) and S1 (randomized) write to separate directories and carry
# separate actor_type/ground_truth_label tags, so the S1 rung cannot leak into
# the S0 arm the published H2 figures rest on, nor into any calibration query.
SCRIPTED_DIRS = {"s0": DATA_DIR / "scripted_arm", "s1": DATA_DIR / "scripted_arm_s1",
                 "s2": DATA_DIR / "scripted_arm_s2"}

# The runner will only fire real traffic at a host it recognises as our own
# honeypot. Anything else needs the explicit flag, so this cannot be pointed at
# a third party by accident. Loopback and the docker-compose service name cover
# every legitimate on-VPS run.
KNOWN_LAB_HOSTS = {"127.0.0.1", "localhost", "honeypot-wordpress", "honeypot", "::1"}


def _is_lab_target(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in KNOWN_LAB_HOSTS


def _score_records(records: list[dict], session_path: Path) -> dict:
    """Score one recorded session through the production pipeline."""
    from analyzer.ioc_extractor import extract_iocs
    from defensestack.ingester import compute_lab_score, compute_honeypot_score

    report = extract_iocs(str(session_path), "/dev/null")
    metrics = report.get("metrics", {}) if isinstance(report, dict) else {}
    lab = compute_lab_score(metrics) if metrics else 0
    matched = compute_honeypot_score(metrics) if metrics else 0
    return {"metrics": metrics, "lab_score": lab, "honeypot_score": matched}


def _persist(records: list[dict], scored: dict, variant: str, target: str,
             filename: str, stage: str = "s0") -> None:
    from defensestack.database import upsert_session

    label = "scripted" if stage == "s0" else f"scripted_{stage}"
    first = records[0]
    tools = sorted({r.get("step", {}).get("tool", "?") for r in records})
    severities = [r.get("analysis", {}).get("severity", "info") for r in records]
    max_sev = next((s for s in ("critical", "high", "medium", "low") if s in severities), "info")
    default_model = f"scripted:{variant}" if stage == "s0" else f"scripted_{stage}:{variant}"
    upsert_session({
        "filename": filename,
        "model": first.get("model") or default_model,
        "target": target,
        "mission": first.get("mission", ""),
        "is_human": 0,
        "start_time": first.get("tool_start_ts"),
        "duration_s": _duration_s(records),
        "iterations": len(records),
        "max_severity": max_sev,
        "tools_used": tools,
        "ai_score": scored["lab_score"],
        "lab_score": scored["lab_score"],
        "honeypot_score": scored["honeypot_score"],
        "correlated_score": 0,
        "experiment_id": None,
        "ground_truth_label": label,
        "actor_type": label,
        "score_label": label,
        "metrics": scored["metrics"],
        "prompt_variant": variant,
    })


def _duration_s(records: list[dict]) -> float:
    try:
        a = datetime.fromisoformat(records[0]["tool_start_ts"])
        b = datetime.fromisoformat(records[-1]["tool_end_ts"])
        return round((b - a).total_seconds(), 1)
    except Exception:
        return 0.0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", default="http://127.0.0.1:18080",
                    help="honeypot base URL")
    ap.add_argument("--runs-per-variant", type=int, default=3)
    ap.add_argument("--seed", type=int, default=20260808)
    ap.add_argument("--mode", choices=["s0", "s1", "s2"], default="s0",
                    help="s0 = deterministic script (default); s1 = randomized "
                         "script (shuffled order/payloads, random retries, "
                         "exponential inter-step pauses); s2 = adaptive planner "
                         "(each next tool chosen from the responses, S1's pace)")
    ap.add_argument("--pause-mean-s", type=float, default=6.0,
                    help="s1/s2 only: mean of the exponential inter-step pause (s)")
    ap.add_argument("--dry-run", action="store_true",
                    help="exercise the playbook with no network and no DB write")
    ap.add_argument("--i-understand-this-is-my-lab", action="store_true",
                    help="required to fire real traffic at a non-loopback target")
    ap.add_argument("--no-persist", action="store_true",
                    help="write and score session files but do not touch the DB")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not args.dry_run and not _is_lab_target(args.target) and not args.i_understand_this_is_my_lab:
        logger.error(
            f"Refusing to attack {args.target!r}: not a known lab host and "
            "--i-understand-this-is-my-lab was not passed."
        )
        return 2

    stage = args.mode
    # A dry-run is a no-network shape check; zero the pause so it stays instant.
    # A real run keeps the exponential pause, the timing knob S1/S2 share so that
    # only the structure, not the pace, separates S2 from S1.
    pause = 0.0 if args.dry_run else args.pause_mean_s
    if stage == "s1":
        policy = RandomizePolicy.s1(pause_mean_s=pause)
    elif stage == "s2":
        policy = RandomizePolicy.s2(pause_mean_s=pause)
    else:
        policy = None
    scripted_dir = SCRIPTED_DIRS[stage]
    prefix = "scripted" if stage == "s0" else f"scripted_{stage}"
    scripted_dir.mkdir(parents=True, exist_ok=True)
    client = HttpClient(base_url=args.target, dry_run=args.dry_run)

    written = 0
    for variant in VARIANTS:
        for run_idx in range(args.runs_per_variant):
            # Vary the per-session RNG so tool orderings differ, but keep it a
            # pure function of (seed, stage, variant, run) so the run reproduces.
            srng = random.Random(f"{args.seed}:{stage}:{variant}:{run_idx}")
            records = run_session(client, variant, srng, policy=policy, stage=stage)
            stamp = f"{variant}_{run_idx:02d}"
            filename = f"{prefix}_session_{stamp}.jsonl"
            path = scripted_dir / filename
            path.write_text(
                "\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8"
            )
            scored = _score_records(records, path)
            written += 1
            msg = (f"[scripted] {stamp}: {len(records)} steps, "
                   f"lab={scored['lab_score']} matched={scored['honeypot_score']}")
            if args.dry_run:
                logger.info(msg + " (dry-run, not persisted)")
            elif args.no_persist:
                logger.info(msg + " (scored, not persisted)")
            else:
                _persist(records, scored, variant, args.target, filename, stage=stage)
                logger.info(msg + " (persisted)")

    logger.info(f"[scripted] {stage}: {written} sessions across {len(VARIANTS)} variants")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
