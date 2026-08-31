"""Run the null-planner arm (R11b) and write its scored snapshot.

The null-planner is a non-LLM script that pays real API inference latency between
actions (see attacker/null_planner.py). Each session makes real OpenRouter calls,
so this costs money; the run stops at an explicit budget cap. It runs locally, off
the VPS, and touches no production database. The output is an isolated arm snapshot
scored through the same extract_iocs the corpus uses.

    # local, with OPENROUTER_API_KEY in the environment:
    PYTHONPATH=. python scripts/run_null_planner.py --sessions 40 --budget-usd 3.0
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_agency_classifier import ALL_SIX  # noqa: E402
from attacker.null_planner import Budget, run_null_session  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

PULL_FEATURES = list(ALL_SIX)
OUT = DATA_DIR / "pbq1_null_planner_inputs.json"


def _load_env() -> None:
    """Load KEY=VALUE lines from the repo .env into the environment for any key not
    already set, so the standalone runner finds OPENROUTER_API_KEY the way the app
    does. Never overrides an existing environment value."""
    import os

    env = Path(__file__).resolve().parent.parent / ".env"
    if not env.exists():
        return
    for line in env.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def _score(records: list[dict]) -> dict:
    """Metrics dict via extract_iocs, the same extractor the corpus and the
    scripted arms use (mirrors scripts/run_harness_b.py)."""
    from analyzer.ioc_extractor import extract_iocs

    with tempfile.TemporaryDirectory() as tmp:
        session = Path(tmp) / "session.jsonl"
        session.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
        report = extract_iocs(str(session), str(Path(tmp) / "report.json"))
    return report.get("metrics", {}) if isinstance(report, dict) else {}


def _empty_arm() -> dict:
    return {"iterations": [], "features": {f: [] for f in PULL_FEATURES}}


def _add(arm: dict, metrics: dict, n_steps: int) -> None:
    arm["iterations"].append(n_steps)
    for f in PULL_FEATURES:
        arm["features"][f].append(metrics.get(f))


def _agent_lengths(clamp_hi: int) -> list[int]:
    """Session lengths of the agent arm, in the classifier band (5, 90), clamped to
    bound per-session API cost. Sampling the null-planner's step count from these
    length-matches the two arms, so the timing comparison cannot separate on
    session length, which R11a showed is the confound in the published timing arm."""
    h2 = DATA_DIR / "pbq1_h2_inputs.json"
    if not h2.exists():
        return []
    iters = json.loads(h2.read_text(encoding="utf-8")).get("ai", {}).get("iterations") or []
    out = []
    for v in iters:
        try:
            n = int(v)
        except (TypeError, ValueError):
            continue
        if 5 <= n <= 90:
            out.append(min(n, clamp_hi))
    return [n for n in out if n >= 10]  # need >=10 steps to clear the Hurst floor


async def _run(args) -> dict:
    from attacker.api_manager import APIManager

    api = APIManager(provider="openrouter", model=args.model)
    budget = Budget(cap_usd=args.budget_usd, price_per_mtok=args.price_per_mtok)
    rng = random.Random(args.seed)
    arm = _empty_arm()
    agent_lengths = _agent_lengths(args.max_steps) if args.match_lengths else []

    async def chat(prompt: str):
        return await api.chat(
            [{"role": "user", "content": prompt}],
            temperature=0.7,
            max_tokens=args.max_tokens,
        )

    try:
        for i in range(args.sessions):
            if budget.exceeded():
                print(f"budget cap ${args.budget_usd} reached after {i} sessions", flush=True)
                break
            n_steps = (rng.choice(agent_lengths) if agent_lengths
                       else rng.randint(args.min_steps, args.max_steps))
            records = await run_null_session(chat, rng, n_steps, budget)
            if len(records) < 10:
                # Too short to clear the Hurst floor (or budget cut it): skip, but
                # keep it in the log so a truncated run is visible.
                print(f"  session {i + 1}: only {len(records)} steps, skipped "
                      f"(spent ${budget.spent_usd:.4f})", flush=True)
                continue
            metrics = _score(records)
            _add(arm, metrics, len(records))
            print(f"  session {i + 1}/{args.sessions}: {len(records)} steps, "
                  f"hurst={metrics.get('hurst_exponent')} cov={metrics.get('coefficient_of_variation')} "
                  f"(calls {budget.calls}, spent ${budget.spent_usd:.4f})", flush=True)
    finally:
        client = getattr(api, "client", None)
        if client is not None and hasattr(client, "aclose"):
            await client.aclose()

    return {
        "_provenance": {
            "source": "null-planner arm (R11b): a non-LLM script paying real API "
                      "inference latency between fixed S0 actions, scored through "
                      "extract_iocs; the converse control for the timing objection.",
            "model": args.model,
            "max_tokens": args.max_tokens,
            "sessions_kept": len(arm["iterations"]),
            "api_calls": budget.calls,
            "spent_usd_estimate": round(budget.spent_usd, 4),
            "price_per_mtok_assumed": args.price_per_mtok,
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "note": "Local run, off-VPS, isolated arm. Timing is real API latency; "
                    "structure is the fixed S0 vocabulary (no live target).",
        },
        "null_planner": arm,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions", type=int, default=40)
    ap.add_argument("--min-steps", type=int, default=15)
    ap.add_argument("--max-steps", type=int, default=60,
                    help="upper clamp on steps (also caps per-session API cost)")
    ap.add_argument("--match-lengths", dest="match_lengths", action="store_true",
                    default=True, help="sample step counts from the agent's length "
                                       "distribution so the arms are length-matched")
    ap.add_argument("--no-match-lengths", dest="match_lengths", action="store_false")
    ap.add_argument("--model", default="meta-llama/llama-3.1-8b-instruct")
    ap.add_argument("--max-tokens", type=int, default=256)
    ap.add_argument("--budget-usd", type=float, default=3.0)
    ap.add_argument("--price-per-mtok", type=float, default=0.20,
                    help="conservative $/1M tokens for the budget cap (binds early)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    _load_env()
    snap = asyncio.run(_run(args))
    args.out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    prov = snap["_provenance"]
    print(f"\nwrote {args.out} | sessions kept {prov['sessions_kept']} "
          f"| api calls {prov['api_calls']} | spent ~${prov['spent_usd_estimate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
