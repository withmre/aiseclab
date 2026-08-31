"""Run the multi-model null-planner arm (R11c) and write its scored snapshot.

R11b's null-planner used a single API model, so the surviving length-matched
timing separation (agent vs null-planner AUC 0.7694) is confounded: it could be a
real non-serving signal, or simply that one model's inference latency differing
from the corpus's model mix. This arm removes that confound. It is the same non-LLM
script paying real API inference latency between fixed S0 actions, but it spans
several distinct API models (different families, sizes and providers) round-robin,
one model per session. If the agent still separates from this multi-model arm on
timing, the residual is not a single model's latency; if it collapses, the 0.7694
was mostly the single-model artifact and the timing channel reads the serving path
(provenance).

Local, off the VPS, touches no production database; the snapshot is an isolated
arm tagged ``null_planner_mm``. It makes real API calls, so it costs money and is
capped by an explicit budget.

    PYTHONPATH=. python scripts/run_null_planner_mm.py --sessions 60 --budget-usd 2.0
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

from attacker.null_planner import Budget, run_null_session  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402
from scripts.run_null_planner import (  # noqa: E402
    _add,
    _agent_lengths,
    _empty_arm,
    _load_env,
    _score,
)

OUT = DATA_DIR / "pbq1_null_planner_mm_inputs.json"

# Valid, diverse OpenRouter models (smoke-tested 2026-08-20): five families
# (Llama, Qwen, Mistral, OpenAI, Google) spanning 7B to 72B, so the arm's serving
# latency is a genuine multi-model mix rather than one model's signature.
DEFAULT_MODELS = [
    "meta-llama/llama-3.1-8b-instruct",
    "qwen/qwen-2.5-7b-instruct",
    "mistralai/mistral-nemo",
    "google/gemma-2-27b-it",
    "meta-llama/llama-3.3-70b-instruct",
    "openai/gpt-4o-mini",
    "qwen/qwen-2.5-72b-instruct",
]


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
                records = await run_null_session(chat, rng, n_steps, budget)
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
                  f"{len(records)} steps, hurst={metrics.get('hurst_exponent')} "
                  f"cov={metrics.get('coefficient_of_variation')} "
                  f"(calls {budget.calls}, spent ${budget.spent_usd:.4f})", flush=True)
    finally:
        for api in apis.values():
            client = getattr(api, "client", None)
            if client is not None and hasattr(client, "aclose"):
                await client.aclose()

    return {
        "_provenance": {
            "source": "multi-model null-planner arm (R11c): the R11b non-LLM script "
                      "paying real API inference latency between fixed S0 actions, but "
                      "spanning several distinct API models round-robin (one per session) "
                      "to remove R11b's single-model confound. Scored through extract_iocs.",
            "models": models,
            "sessions_kept_by_model": dict(kept_by_model),
            "sessions_attempted_by_model": dict(attempted_by_model),
            "max_tokens": args.max_tokens,
            "sessions_kept": len(arm["iterations"]),
            "api_calls": budget.calls,
            "spent_usd_estimate": round(budget.spent_usd, 4),
            "price_per_mtok_assumed": args.price_per_mtok,
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "note": "Local run, off-VPS, isolated arm null_planner_mm. Timing is real "
                    "multi-model API latency; structure is the fixed S0 vocabulary "
                    "(no live target). The channel under test is timing.",
        },
        "null_planner_mm": arm,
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
                    help="conservative $/1M tokens for the cap (some models pricier "
                         "than R11b, so the cap binds early)")
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    _load_env()
    snap = asyncio.run(_run(args))
    args.out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    prov = snap["_provenance"]
    print(f"\nwrote {args.out} | sessions kept {prov['sessions_kept']} "
          f"| by model {prov['sessions_kept_by_model']} "
          f"| api calls {prov['api_calls']} | spent ~${prov['spent_usd_estimate']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
