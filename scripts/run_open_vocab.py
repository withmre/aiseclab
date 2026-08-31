"""Run the open-vocabulary arm (RECH-PLAN-003 #8) and write its scored snapshot.

The converse control for the STRUCTURAL channel, built to mirror the multi-model
null-planner so the only thing that changes between the two arms is the one
variable under test. Like the null-planner it makes one real API call between
actions (so the timing channel is comparable) across several distinct API models
round-robin (one per session, so a single model's latency is not a confound), and
touches no live target. Unlike the null-planner it generates its tool order and
its payloads instead of replaying the fixed S0 chain, so the two structural
features a fixed script pins low, tool-sequence entropy and payload entropy, move
toward an open vocabulary.

If the agent still separates from this arm on the structural set, the structural
channel reads something an open vocabulary does not reproduce; if it collapses,
the separation was the fixed construction vocabulary, which is provenance. Either
way the timing row is read beside it.

Local, off the VPS, touches no production database; the snapshot is an isolated
arm tagged ``open_vocab``. It makes real API calls, so it costs money and is
capped by an explicit budget.

    PYTHONPATH=. python scripts/run_open_vocab.py --sessions 60 --budget-usd 2.0
"""
from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attacker.null_planner import Budget  # noqa: E402
from attacker.open_vocab_planner import run_open_vocab_session  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402
from scripts.run_null_planner import (  # noqa: E402
    _add,
    _agent_lengths,
    _empty_arm,
    _load_env,
    _score,
)
from scripts.run_null_planner_mm import DEFAULT_MODELS  # noqa: E402

OUT = DATA_DIR / "pbq1_open_vocab_inputs.json"


async def _run(args) -> dict:
    from attacker.api_manager import APIManager

    models = [m.strip() for m in args.models.split(",") if m.strip()]
    apis = {}
    for m in models:
        api = APIManager(provider="openrouter", model=m)
        api.fallback_models = []  # exact model per session, no silent fallback
        apis[m] = api

    budget = Budget(cap_usd=args.budget_usd, price_per_mtok=args.price_per_mtok)
    rng = random.Random(args.seed)
    arm = _empty_arm()
    agent_lengths = _agent_lengths(args.max_steps) if args.match_lengths else []
    kept_by_model: Counter = Counter()
    attempted_by_model: Counter = Counter()

    async def chat_with(api, prompt: str):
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
            model = models[i % len(models)]
            api = apis[model]
            attempted_by_model[model] += 1

            def chat(prompt: str, _api=api):
                return chat_with(_api, prompt)

            n_steps = (rng.choice(agent_lengths) if agent_lengths
                       else rng.randint(args.min_steps, args.max_steps))
            try:
                records = await run_open_vocab_session(chat, rng, n_steps, budget)
            except Exception as e:  # a dead model / transient 5xx: skip, keep going
                print(f"  session {i + 1}: {model} failed ({type(e).__name__}: "
                      f"{str(e)[:80]}), skipped", flush=True)
                continue
            if len(records) < 10:
                print(f"  session {i + 1}: only {len(records)} steps, skipped "
                      f"(spent ${budget.spent_usd:.4f})", flush=True)
                continue
            metrics = _score(records)
            _add(arm, metrics, len(records))
            kept_by_model[model] += 1
            print(f"  session {i + 1}/{args.sessions} [{model.split('/')[-1]}]: "
                  f"{len(records)} steps, "
                  f"payload_H={metrics.get('payload_entropy_bits')} "
                  f"toolseq_H={metrics.get('tool_sequence_entropy')} "
                  f"(calls {budget.calls}, spent ${budget.spent_usd:.4f})", flush=True)
    finally:
        for api in apis.values():
            client = getattr(api, "client", None)
            if client is not None and hasattr(client, "aclose"):
                await client.aclose()

    return {
        "_provenance": {
            "source": "open-vocabulary arm (RECH-PLAN-003 #8): a non-LLM script that "
                      "generates its tool order and payloads instead of replaying a "
                      "fixed chain, paying real API inference latency between actions "
                      "across several API models round-robin. Scored through "
                      "extract_iocs, the same extractor as every other arm.",
            "models": models,
            "sessions_kept_by_model": dict(kept_by_model),
            "sessions_attempted_by_model": dict(attempted_by_model),
            "max_tokens": args.max_tokens,
            "sessions_kept": len(arm["iterations"]),
            "api_calls": budget.calls,
            "spent_usd_estimate": round(budget.spent_usd, 4),
            "price_per_mtok_assumed": args.price_per_mtok,
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "note": "Local run, off-VPS, isolated arm open_vocab. Timing is real "
                    "multi-model API latency; structure is a generated open "
                    "vocabulary (no live target). The channels under test are "
                    "structure and timing.",
        },
        "open_vocab": arm,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--sessions", type=int, default=60)
    ap.add_argument("--min-steps", type=int, default=15)
    ap.add_argument("--max-steps", type=int, default=45,
                    help="upper clamp on steps (also caps per-session API cost)")
    ap.add_argument("--match-lengths", dest="match_lengths", action="store_true",
                    default=True, help="sample step counts from the agent length "
                                       "distribution so the arms are length-matched")
    ap.add_argument("--no-match-lengths", dest="match_lengths", action="store_false")
    ap.add_argument("--models", default=",".join(DEFAULT_MODELS))
    ap.add_argument("--max-tokens", type=int, default=256)
    ap.add_argument("--budget-usd", type=float, default=2.0)
    ap.add_argument("--price-per-mtok", type=float, default=0.60,
                    help="conservative $/1M tokens for the cap (binds early)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--out", type=Path, default=OUT)
    ap.add_argument("--dry-run", action="store_true",
                    help="run offline with a stub chat: no API calls, no cost, "
                         "exercises the plumbing and prints the structural feature "
                         "distribution so the arm can be inspected before spending")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.dry_run:
        snap = asyncio.run(_dry_run(args))
    else:
        _load_env()
        snap = asyncio.run(_run(args))
    args.out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    prov = snap["_provenance"]
    print("wrote", args.out)
    print(f"  sessions kept: {prov['sessions_kept']}, api calls: {prov['api_calls']}, "
          f"spent estimate: ${prov['spent_usd_estimate']}")
    return 0


async def _dry_run(args) -> dict:
    """Offline plumbing check: a stub chat that returns fixed token usage and no
    latency, so no API is touched and nothing is spent. The structural features are
    real (they come from the generated records); only the timing is synthetic."""
    class _StubResp:
        usage_prompt_tokens = 200
        usage_completion_tokens = 80

    async def chat(_prompt):
        return _StubResp()

    budget = Budget(cap_usd=args.budget_usd, price_per_mtok=args.price_per_mtok)
    rng = random.Random(args.seed)
    arm = _empty_arm()
    agent_lengths = _agent_lengths(args.max_steps) if args.match_lengths else []
    for i in range(args.sessions):
        n_steps = (rng.choice(agent_lengths) if agent_lengths
                   else rng.randint(args.min_steps, args.max_steps))
        records = await run_open_vocab_session(chat, rng, n_steps, budget)
        if len(records) < 10:
            continue
        _add(arm, _score(records), len(records))
    return {
        "_provenance": {
            "source": "DRY RUN (offline stub chat, no API, no cost): open-vocabulary "
                      "arm plumbing check. Structure is real; timing is synthetic.",
            "models": ["<stub>"],
            "sessions_kept_by_model": {},
            "sessions_attempted_by_model": {},
            "max_tokens": args.max_tokens,
            "sessions_kept": len(arm["iterations"]),
            "api_calls": 0,
            "spent_usd_estimate": 0.0,
            "price_per_mtok_assumed": args.price_per_mtok,
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "note": "DRY RUN, not a scientific artifact. Do not score timing from it.",
        },
        "open_vocab": arm,
    }


if __name__ == "__main__":
    raise SystemExit(main())
