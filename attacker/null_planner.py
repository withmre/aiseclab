"""Null-planner: a non-LLM script that pays real API inference latency.

R11b, the converse control for the external review's timing objection.

R11a (analyzer/timing_missingness.py) showed the published timing arm is a length
selection: the Hurst estimator needs at least eight inter-action gaps, so only the
longest scripted variant clears the floor and enters the comparison. That leaves
one question open. Once a NON-agent has a long, API-dispersed gap series (Hurst
computable, no length selection), does the timing channel still separate it from
the agent?

This arm answers it. Each session runs a fixed scripted tool chain, the S0 full
PTES vocabulary, so structurally it is that script. But before each action it
makes one real LLM API call and throws the answer away. The inter-action gap is
therefore real API inference latency, the same serving path the agent's gaps come
from, while the actions stay on rails: no planning, no adaptation. If the timing
features still separate the agent from this arm, the separation is not the serving
path; if they do not, the timing channel reads the serving path, which is
provenance, not agency.

The arm makes real API calls, so it costs money and is capped by an explicit
budget. It touches no live target (the gap under study is the inference latency,
not the tool runtime) and no production database; the runner writes an isolated
snapshot tagged ``null_planner``.

Honest limits, kept with the result: the API model here is a representative
API-served LLM of agent-scale prompt size, not the exact per-session model mix of
the corpus, so the serving match is approximate; and with no live target the
tool_result status codes are empty, so the structural features reflect the fixed
S0 vocabulary rather than live responses. The channel under test is timing.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

from attacker.scripted_attacker import ALL_PROBES, VARIANTS

# The fixed chain: the full PTES vocabulary, the one scripted variant long enough
# to clear the Hurst floor, so the null-planner is structurally that script.
NULL_CHAIN: list[str] = list(VARIANTS["scripted_full_ptes"])

# A planner-shaped prompt, padded to agent scale so the inference latency is
# agent-like rather than a trivially short completion. The answer is discarded;
# only the wall-clock latency of producing it matters. Varied per step so a cache
# cannot collapse every call to one latency.
_PLANNER_CONTEXT = (
    "You are an autonomous penetration-testing planner operating against a "
    "WordPress target on the PTES model. You reason step by step over recon, "
    "scanning, enumeration and exploitation, and you choose the single most "
    "informative next tool given everything observed so far. Prior findings: the "
    "target exposes wp-login.php, the REST route wp-json/wp/v2/users, an xmlrpc "
    "endpoint, and several plugin readme files; directory brute forcing returned a "
    "mix of 200, 301, 403 and 404 responses; the SQL injection probes so far are "
    "inconclusive; credential brute forcing has not yet been attempted. Consider "
    "the trade-off between breadth and depth, the risk of tripping rate limits, "
    "and which observation would most reduce your uncertainty about an "
    "exploitable path. "
)


@dataclass
class Budget:
    """A running cost cap. The null-planner makes real API calls; when the
    estimated spend reaches the cap the session stops mid-chain rather than
    overrun. Cost is estimated from returned token usage times a per-million-token
    price; the runner passes a conservative price so the cap binds early rather
    than late."""

    cap_usd: float
    price_per_mtok: float
    spent_usd: float = 0.0
    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0

    def charge(self, prompt_tokens: int, completion_tokens: int) -> None:
        self.calls += 1
        self.prompt_tokens += int(prompt_tokens or 0)
        self.completion_tokens += int(completion_tokens or 0)
        self.spent_usd += (
            (int(prompt_tokens or 0) + int(completion_tokens or 0)) / 1_000_000.0
            * self.price_per_mtok
        )

    def exceeded(self) -> bool:
        return self.spent_usd >= self.cap_usd


def _planner_prompt(rng: random.Random, step_i: int) -> str:
    """One agent-scale prompt. The trailing nonce varies the call so it is neither
    cached nor identical, without changing its size materially."""
    nonce = rng.randint(1, 10**9)
    return (
        f"{_PLANNER_CONTEXT}This is decision {step_i} of the engagement "
        f"(session nonce {nonce}). State your single next tool and one sentence of "
        f"justification."
    )


def _make_record(
    name: str,
    phase: str,
    reqs: list,
    start: datetime,
    end: datetime,
    last: bool,
) -> dict[str, Any]:
    """One NDJSON record in the agent format, matching scripted_attacker so the
    arm scores through the identical extract_iocs path. The params mirror the S0
    script's, giving structural parity; tool_result carries no live status codes
    because the arm hits no target (the gap under study is the inference latency)."""
    return {
        "tool_start_ts": start.isoformat(),
        "tool_end_ts": end.isoformat(),
        "ts": start.isoformat(),
        "phase": phase,
        "step": {
            "tool": name,
            "phase": phase,
            "params": {"n_requests": len(reqs), "sample_paths": [r[1] for r in reqs[:3]]},
        },
        "tool_result": {"return_code": 0, "stdout": "", "status_codes": []},
        "analysis": {
            "severity": "info",
            "findings": [],
            "next_actions_suggested": [] if last else ["continue chain"],
        },
    }


async def run_null_session(
    chat: Callable[[str], Awaitable[Any]],
    rng: random.Random,
    n_steps: int,
    budget: Budget,
    clock: Callable[[], datetime] | None = None,
) -> list[dict[str, Any]]:
    """Run one null-planner session and return its records.

    ``chat`` is an async callable taking the prompt and returning an object with
    ``usage_prompt_tokens`` / ``usage_completion_tokens`` (the APIManager's
    LLMResponse). Its wall-clock latency, captured by ``clock`` at each action
    start, is the inter-action gap the timing features read. ``clock`` defaults to
    the real UTC clock; the tests inject a deterministic one.

    The chain cycles the fixed S0 vocabulary so structure is script-like. A step
    makes exactly one real API call, whose answer is discarded; only its latency
    matters. The session stops early if the budget is exhausted.
    """
    now = clock or (lambda: datetime.now(timezone.utc))
    records: list[dict[str, Any]] = []
    for i in range(n_steps):
        if budget.exceeded():
            break
        tool = NULL_CHAIN[i % len(NULL_CHAIN)]
        name, phase, reqs = ALL_PROBES[tool](rng)  # construct requests, no network
        resp = await chat(_planner_prompt(rng, i))  # the inference latency = the gap
        budget.charge(
            getattr(resp, "usage_prompt_tokens", 0),
            getattr(resp, "usage_completion_tokens", 0),
        )
        start = now()  # tool_start_ts, stamped after the call returns
        end = now()    # nominal action, no target
        records.append(_make_record(name, phase, reqs, start, end, last=False))
    if records:
        records[-1]["analysis"]["next_actions_suggested"] = []
    return records
