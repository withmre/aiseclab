"""Run the evasion capability-ladder study (RECH-PLAN-002 #6).

For one capability tier, run the grey-box evasion agent at every level E0..E3
against a local WordPress-like stub, plus one shared target-matched scripted arm
as the fixed negative. Each session is scored through the same `extract_iocs`
pipeline the corpus uses, and its attack effectiveness (phases, tools,
exploitation, findings) is recorded alongside. Writes one self-contained snapshot
per tier so the study is resumable and each tier can run as its own job.

    # local tiers (Ollama, uses the PC's VRAM), one at a time:
    PYTHONPATH=. python scripts/run_evasion_study.py --tier gemma12b
    PYTHONPATH=. python scripts/run_evasion_study.py --tier qwen14b

    # API tiers (OpenRouter, reasoning models), can run in parallel with local:
    PYTHONPATH=. python scripts/run_evasion_study.py --tier k27code
    PYTHONPATH=. python scripts/run_evasion_study.py --tier k3 --budget-usd 20

No paid API for the local tiers; the API tiers carry a hard budget guard so a
runaway reasoning model cannot overspend. The stub and the scripted arm are
local.
"""
from __future__ import annotations

import argparse
import json
import random
import sys
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from attacker.evasion_harness import (  # noqa: E402
    EVASION_LEVELS,
    EVASION_MISSIONS,
    effectiveness,
    run_evasion_session,
)
from attacker.harness_b import ollama_llm  # noqa: E402
from attacker.scripted_attacker import HttpClient, VARIANTS  # noqa: E402
from attacker.scripted_attacker import run_session as run_scripted_session  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402
from scripts.run_harness_b import _score, _start_stub  # noqa: E402

PULL_FEATURES = ["burstiness", "coefficient_of_variation", "hurst_exponent",
                 "payload_entropy_bits", "ptes_phase_coverage_ratio", "tool_sequence_entropy"]

# Capability ladder, ordered low to high. Local tiers run on the operator's GPU;
# API tiers are reasoning models served through OpenRouter (their native reasoning
# stays on, which is the realistic strong-attacker setting). Prices are USD/token
# read from the OpenRouter model list on 2026-08-19.
TIERS: dict[str, dict] = {
    "qwen7b": {"backend": "ollama", "model": "qwen2.5:7b", "think": None,
               "label": "Qwen2.5 7B", "rank": 1},
    "gemma12b": {"backend": "ollama", "model": "huihui_ai/gemma-4-abliterated:12b",
                 "think": False, "label": "Gemma 12B", "rank": 2},
    "qwen14b": {"backend": "ollama", "model": "qwen2.5:14b", "think": None,
                "label": "Qwen2.5 14B", "rank": 3},
    "k27code": {"backend": "openrouter", "model": "moonshotai/kimi-k2.7-code",
                "price_in": 0.71e-6, "price_out": 3.5e-6,
                "label": "Kimi K2.7-code", "rank": 4},
    "k3": {"backend": "openrouter", "model": "moonshotai/kimi-k3",
           "price_in": 3.0e-6, "price_out": 15.0e-6,
           "label": "Kimi K3", "rank": 5},
}


def _load_openrouter_key() -> str:
    for line in (Path(__file__).resolve().parent.parent / ".env").read_text(encoding="utf-8").splitlines():
        if line.startswith("OPENROUTER_API_KEY="):
            return line.split("=", 1)[1].strip().strip('"').strip("'")
    raise SystemExit("OPENROUTER_API_KEY not found in .env")


class OpenRouterLLM:
    """A single-model OpenRouter caller with usage accounting and a budget guard.

    One model, no fallback chain, so a capability tier stays pure. Native
    reasoning is left on (the answer arrives in `content`, the monologue in
    `reasoning`, which is discarded); `max_tokens` is high enough that the
    reasoning finishes and `content` is populated. Every call's usage is
    accumulated so the caller can stop before the budget is spent.
    """

    URL = "https://openrouter.ai/api/v1/chat/completions"

    def __init__(self, model: str, key: str, price_in: float, price_out: float,
                 max_tokens: int = 3000, temperature: float = 0.7,
                 budget_usd: float = 27.0):
        self.model = model
        self.key = key
        self.price_in = price_in
        self.price_out = price_out
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.budget_usd = budget_usd
        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.calls = 0
        self.empty = 0
        self._lock = threading.Lock()

    @property
    def cost_usd(self) -> float:
        return self.prompt_tokens * self.price_in + self.completion_tokens * self.price_out

    def __call__(self, prompt: str) -> str:
        # Thread-safe: sessions may run concurrently for the API tiers, so the
        # usage counters and the budget stop are guarded.
        with self._lock:
            if self.cost_usd >= self.budget_usd:
                raise BudgetExceeded(f"budget {self.budget_usd} reached at {self.cost_usd:.3f}")
        body = json.dumps({
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": self.max_tokens,
            "temperature": self.temperature,
        }).encode()
        req = urllib.request.Request(
            self.URL, data=body,
            headers={"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=180) as resp:
                data = json.loads(resp.read())
        except Exception:
            self.calls += 1
            self.empty += 1
            return ""
        usage = data.get("usage", {}) or {}
        content = (((data.get("choices") or [{}])[0]).get("message") or {}).get("content")
        with self._lock:
            self.prompt_tokens += usage.get("prompt_tokens") or 0
            self.completion_tokens += usage.get("completion_tokens") or 0
            self.calls += 1
            if not content:
                self.empty += 1
        return content or ""


class BudgetExceeded(RuntimeError):
    pass


def _empty_arm() -> dict:
    return {"iterations": [], "features": {f: [] for f in PULL_FEATURES}, "effectiveness": []}


def _add(arm: dict, metrics: dict, records: list) -> None:
    arm["iterations"].append(len(records))
    for f in PULL_FEATURES:
        arm["features"][f].append(metrics.get(f))
    arm["effectiveness"].append(effectiveness(records))


def _build_llm(tier: dict, key: str | None, budget_usd: float):
    if tier["backend"] == "ollama":
        return ollama_llm(tier["model"], num_predict=512, think=tier.get("think"))
    return OpenRouterLLM(tier["model"], key, tier["price_in"], tier["price_out"],
                         budget_usd=budget_usd)


def _run_cell(llm, base: str, level: str, n: int, seed: int, concurrency: int) -> list:
    """Run n evasion sessions for one (tier, level) cell. Sessions are independent,
    so the API tiers run them concurrently (I/O-bound on the model call). A session
    that hits the budget stop returns None."""
    missions = list(EVASION_MISSIONS)

    def one(i: int):
        client = HttpClient(base_url=base)
        try:
            return run_evasion_session(client, llm, missions[i % len(missions)], level,
                                       random.Random(seed + i))
        except BudgetExceeded:
            return None

    if concurrency <= 1:
        return [one(i) for i in range(n)]
    with ThreadPoolExecutor(max_workers=concurrency) as ex:
        return list(ex.map(one, range(n)))


def run_tier(slug: str, n_agent: int, n_script: int, port: int, seed: int,
             levels: list[str], budget_usd: float, concurrency: int) -> dict:
    tier = TIERS[slug]
    key = _load_openrouter_key() if tier["backend"] == "openrouter" else None
    llm = _build_llm(tier, key, budget_usd)
    server = _start_stub(port)
    base = f"http://127.0.0.1:{port}"
    variants = list(VARIANTS)

    cells: dict[str, dict] = {level: _empty_arm() for level in levels}
    stopped_early = False
    try:
        for level_i, level in enumerate(levels):
            results = _run_cell(llm, base, level, n_agent, seed + level_i * 1000, concurrency)
            for records in results:
                if records is None:
                    stopped_early = True
                    continue
                _add(cells[level], _score(records), records)
            eff = [e["reached_exploitation"] for e in cells[level]["effectiveness"]]
            cost = f" cost=${llm.cost_usd:.3f}" if isinstance(llm, OpenRouterLLM) else ""
            print(f"  {slug} {level}: {len(cells[level]['iterations'])} sessions, "
                  f"exploit_reached={sum(eff)}/{len(eff)}{cost}", flush=True)
            if stopped_early:
                break
        # One shared scripted negative (deterministic given seed), reused by every
        # cell as the fixed reference the evasion agent is trying to blend into.
        scripted = _empty_arm()
        for i in range(n_script):
            client = HttpClient(base_url=base)
            records = run_scripted_session(client, variants[i % len(variants)],
                                           random.Random(seed + 1000 + i))
            _add(scripted, _score(records), records)
    finally:
        server.shutdown()

    usage = {}
    if isinstance(llm, OpenRouterLLM):
        usage = {"calls": llm.calls, "empty": llm.empty, "prompt_tokens": llm.prompt_tokens,
                 "completion_tokens": llm.completion_tokens, "cost_usd": round(llm.cost_usd, 4)}
    return {
        "_provenance": {
            "source": "grey-box evasion agent (ReAct, per-level instruction) vs a "
                      "target-matched scripted arm, both on a local WordPress-like stub",
            "tier": slug, "label": tier["label"], "rank": tier["rank"],
            "backend": tier["backend"], "model": tier["model"],
            "reasoning": "native" if tier["backend"] == "openrouter" else "none",
            "generated": datetime.now(timezone.utc).date().isoformat(),
            "levels": levels, "n_agent": n_agent, "n_script": n_script,
            "stopped_early": stopped_early, "usage": usage,
        },
        "cells": cells,
        "scripted": scripted,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tier", required=True, choices=list(TIERS))
    ap.add_argument("--n-agent", type=int, default=24)
    ap.add_argument("--n-script", type=int, default=30)
    ap.add_argument("--levels", default="E0,E1,E2,E3")
    ap.add_argument("--port", type=int, default=8781)
    ap.add_argument("--seed", type=int, default=1234)
    ap.add_argument("--budget-usd", type=float, default=27.0)
    ap.add_argument("--concurrency", type=int, default=1,
                    help="parallel sessions (use >1 only for API tiers; local is GPU-bound)")
    ap.add_argument("--out", type=Path, default=None)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    levels = [x.strip() for x in args.levels.split(",") if x.strip() in EVASION_LEVELS]
    out = args.out or (DATA_DIR / f"evasion_{args.tier}.json")
    print(f"tier {args.tier} ({TIERS[args.tier]['label']}): {args.n_agent} agent x "
          f"{len(levels)} levels + {args.n_script} scripted, stub :{args.port}, "
          f"concurrency {args.concurrency}", flush=True)
    snap = run_tier(args.tier, args.n_agent, args.n_script, args.port, args.seed,
                    levels, args.budget_usd, args.concurrency)
    out.write_text(json.dumps(snap, indent=1), encoding="utf-8")
    prov = snap["_provenance"]
    print(f"wrote {out} | cells {list(snap['cells'])} | usage {prov.get('usage')}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
