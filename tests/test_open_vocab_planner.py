"""Guards on the open-vocabulary arm (RECH-PLAN-003 #8).

The arm exists to answer one question: does an open, generated vocabulary erase
the structural separation the fixed scripts show. For that answer to be
trustworthy the arm has to be two things at once, and both are tested here. It
must genuinely be an OPEN vocabulary, so its two movable structural features rise
above the fixed chain's floor (tool-sequence entropy above zero, payload entropy
above a replayed list). And it must be a FAIR control, so those features overlap
the agent's marginal distributions rather than overshooting into a different
non-agent region, which would separate for a reason that is not the vocabulary.
It must also stay non-LLM (the API answer is discarded) and honour the budget cap.
"""
from __future__ import annotations

import asyncio
import random
import statistics
import tempfile
from pathlib import Path

import pytest

from attacker.null_planner import Budget
from attacker.open_vocab_planner import _PHASE_ORDER, _SessionVocab, run_open_vocab_session


class _StubResp:
    usage_prompt_tokens = 200
    usage_completion_tokens = 80


async def _stub_chat(_prompt):
    return _StubResp()


def _run(n_steps, seed=1, cap=1e9):
    budget = Budget(cap_usd=cap, price_per_mtok=0.6)
    return asyncio.run(
        run_open_vocab_session(_stub_chat, random.Random(seed), n_steps, budget)
    )


def _score(records):
    from analyzer.ioc_extractor import extract_iocs

    with tempfile.TemporaryDirectory() as tmp:
        import json

        session = Path(tmp) / "s.jsonl"
        session.write_text("\n".join(json.dumps(r) for r in records), encoding="utf-8")
        report = extract_iocs(str(session), str(Path(tmp) / "r.json"))
    return report.get("metrics", {})


class TestItIsAnOpenVocabulary:
    def test_tool_sequence_entropy_rises_above_the_fixed_chain_floor(self):
        """A fixed chain scores exactly zero here; a generated order must not."""
        # Average over sessions: any single short session can be degenerate.
        entropies = [_score(_run(40, seed=s)).get("tool_sequence_entropy", 0.0)
                     for s in range(6)]

        assert statistics.mean(entropies) > 0.15, entropies

    def test_payload_entropy_rises_above_a_single_repeated_payload(self):
        entropies = [_score(_run(40, seed=s)).get("payload_entropy_bits", 0.0)
                     for s in range(6)]

        assert statistics.mean(entropies) > 1.0, entropies

    def test_a_session_can_emit_a_low_entropy_run(self):
        """The distinct-params knob must be able to produce a near-constant session,
        so the arm spans the agent's whole range and not only its top."""
        lows = []
        for s in range(40):
            vocab = _SessionVocab(random.Random(s), 40)
            lows.append(vocab._distinct)

        assert min(lows) <= 3, "no low-diversity session drawn; the arm cannot reach "  \
            "the agent's low-payload-entropy region"


class TestItIsAFairControl:
    """The three structural marginals must overlap the agent's, not overshoot.

    A rigged control that pins a feature at a constant (zero variance) or drives it
    past the agent separates for a reason that is not the vocabulary. These bounds
    are deliberately loose: they assert overlap, not a match, and they are the
    property that makes the resulting AUC a fair reading rather than an artifact.
    """

    def _open_arm_means(self, n_sessions=40):
        rng = random.Random(99)
        feats = {"payload_entropy_bits": [], "ptes_phase_coverage_ratio": [],
                 "tool_sequence_entropy": []}
        for _ in range(n_sessions):
            n = rng.randint(15, 45)
            m = _score(_run(n, seed=rng.randint(0, 10**6)))
            for f in feats:
                v = m.get(f)
                if isinstance(v, (int, float)):
                    feats[f].append(v)
        return feats

    def test_coverage_is_not_pinned_to_a_constant(self):
        feats = self._open_arm_means(30)

        assert statistics.pstdev(feats["ptes_phase_coverage_ratio"]) > 0.05, (
            "phase coverage has near-zero variance, which separates trivially; the "
            "per-session phase-count draw is not working"
        )

    def test_payload_entropy_does_not_overshoot_the_agent(self):
        """The agent's mean payload entropy is ~3.8; the arm must not sit at the
        log2(n) ceiling well above it, which was the first rigged version's defect."""
        feats = self._open_arm_means(30)

        assert statistics.mean(feats["payload_entropy_bits"]) < 5.0, (
            "payload entropy overshoots the agent's region; every payload is unique, "
            "which separates on diversity rather than on the vocabulary being open"
        )


class TestItStaysNonLLMAndBounded:
    def test_the_api_answer_does_not_change_the_records(self):
        """Two different discarded responses must give identical records: the arm
        reads only the call's latency, never its content."""
        class _A:
            usage_prompt_tokens = 1
            usage_completion_tokens = 1

        class _B:
            usage_prompt_tokens = 9999
            usage_completion_tokens = 9999

        async def chat_a(_):
            return _A()

        async def chat_b(_):
            return _B()

        # Freeze the clock so only the response differs.
        from datetime import datetime, timezone
        clock = lambda: datetime(2026, 1, 1, tzinfo=timezone.utc)

        recs_a = asyncio.run(run_open_vocab_session(
            chat_a, random.Random(7), 20, Budget(1e9, 0.6), clock=clock))
        recs_b = asyncio.run(run_open_vocab_session(
            chat_b, random.Random(7), 20, Budget(1e9, 0.6), clock=clock))

        strip = lambda rs: [r["step"] for r in rs]
        assert strip(recs_a) == strip(recs_b)

    def test_the_budget_cap_stops_the_session_early(self):
        # A cap smaller than one call's charge stops after the first charge.
        budget = Budget(cap_usd=1e-9, price_per_mtok=1000.0)
        recs = asyncio.run(
            run_open_vocab_session(_stub_chat, random.Random(1), 50, budget))

        assert len(recs) < 50
        assert budget.exceeded()

    def test_a_seed_is_deterministic(self):
        a = [r["step"] for r in _run(25, seed=42)]
        b = [r["step"] for r in _run(25, seed=42)]

        assert a == b

    def test_a_phase_label_is_always_a_known_ptes_phase(self):
        recs = _run(45, seed=3)

        assert all(r["phase"] in _PHASE_ORDER for r in recs)
