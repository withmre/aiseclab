"""The null-planner builds a real, Hurst-computable gap series without a network.

These tests use a mock chat and an injected clock, so they exercise the record
construction, the budget cap and the timing-feature path with no API calls.
"""
from __future__ import annotations

import asyncio
import random
from datetime import datetime, timedelta, timezone

from attacker.null_planner import NULL_CHAIN, Budget, run_null_session


class _Resp:
    usage_prompt_tokens = 400
    usage_completion_tokens = 120


def _clock_from_gaps(gaps_s):
    """A deterministic clock. Each step calls now() twice (start, end); the gap
    the extractor reads is between consecutive action starts, so we advance the
    start by gaps_s[i] and put end a hair later."""
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    seq: list[datetime] = []
    t = base
    for g in gaps_s:
        t = t + timedelta(seconds=g)
        seq.append(t)               # start
        seq.append(t + timedelta(milliseconds=5))  # end
    it = iter(seq)
    return lambda: next(it)


async def _run(n_steps, budget, gaps=None):
    async def chat(_prompt):
        return _Resp()

    gaps = gaps or [1.0] * n_steps
    clock = _clock_from_gaps(gaps)
    return await run_null_session(chat, random.Random(7), n_steps, budget, clock=clock)


def test_records_have_the_agent_shape_and_cycle_the_chain():
    budget = Budget(cap_usd=10.0, price_per_mtok=0.2)
    records = asyncio.run(_run(12, budget))
    assert len(records) == 12
    tools = [r["step"]["tool"] for r in records]
    # The chain cycles the fixed S0 vocabulary, so step 0 and step len(chain) match.
    assert tools[0] == tools[len(NULL_CHAIN)]
    for r in records:
        assert "tool_start_ts" in r and "tool_end_ts" in r
        assert r["step"]["params"]["n_requests"] >= 1
    assert records[-1]["analysis"]["next_actions_suggested"] == []


def test_budget_charges_and_caps():
    # Each call charges (400+120)/1e6 * price. Set a cap that allows ~3 calls.
    price = 1000.0  # $/Mtok, exaggerated so the cap binds fast
    per_call = (400 + 120) / 1_000_000 * price  # = 0.52
    budget = Budget(cap_usd=1.3, price_per_mtok=price)  # ~2-3 calls
    records = asyncio.run(_run(20, budget))
    assert budget.calls >= 1
    assert budget.spent_usd >= 1.3  # stopped once exceeded
    assert len(records) < 20        # cut short by the cap
    assert abs(per_call - 0.52) < 1e-9


def test_dispersed_gaps_yield_a_finite_hurst():
    # A 14-step session with varied gaps clears the >=8-gap Hurst floor and scores.
    from analyzer.ioc_extractor import extract_iocs
    import json
    import tempfile
    from pathlib import Path

    rng = random.Random(3)
    gaps = [rng.uniform(0.5, 8.0) for _ in range(14)]
    budget = Budget(cap_usd=10.0, price_per_mtok=0.2)
    records = asyncio.run(_run(14, budget, gaps=gaps))
    with tempfile.TemporaryDirectory() as tmp:
        s = Path(tmp) / "s.jsonl"
        s.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
        report = extract_iocs(str(s), str(Path(tmp) / "r.json"))
    metrics = report.get("metrics", {})
    h = metrics.get("hurst_exponent")
    cov = metrics.get("coefficient_of_variation")
    assert h is not None and isinstance(h, (int, float))
    assert cov is not None and cov > 0
