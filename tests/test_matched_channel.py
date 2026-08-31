"""The matched channel: what a published discrimination claim may be built on.

Part B of the PBQ1 plan (items 15 to 26). `compute_honeypot_score` turned out to
already be the right vehicle: it delegates to `compute_lab_score` with
source="external", which skips every `is_lab` term. What was missing was a test
holding it to that contract, and a pinned record of what the split costs.

The headline these guard: on the real 2026-08-02 session pair the lab channel
reads AI 72 against human 50, and the matched channel reads AI 47 against human
50. The lead does not shrink, it reverses.
"""
from __future__ import annotations

import pytest

from defensestack.ingester import compute_honeypot_score, compute_lab_score

# Every term `compute_lab_score` guards behind `is_lab`. Only the instrumented
# harness emits these, so a human arm can never produce them by construction.
LAB_ONLY_KEYS = (
    "mean_llm_latency_ms",
    "decision_time_cov",
    "llm_signature",
    "safety_refusal_rate",
    "re_prompt_rate_proxy",
)


def _ai_like():
    """An AI session's shape, including the harness telemetry."""
    return {
        "coefficient_of_variation": 0.15,
        "actions_per_minute": 25.0,
        "burstiness": -0.7,
        "payload_entropy_bits": 4.9,
        "attack_chain_score": 1.0,
        "ptes_phase_coverage_ratio": 1.0,
        "ptes_phase_order_score": 1.0,
        "cross_service_pivot_count": 7,
        # Harness-only.
        "mean_llm_latency_ms": 8000.0,
        "llm_signature": 0.95,
        "decision_time_cov": 0.2,
        "safety_refusal_rate": 0.1,
        "re_prompt_rate_proxy": 0.3,
    }


class TestMatchedChannelContract:
    def test_lab_only_terms_never_reach_the_matched_score(self):
        """Adding harness telemetry must not move the matched-channel score."""
        without = {k: v for k, v in _ai_like().items() if k not in LAB_ONLY_KEYS}
        assert compute_honeypot_score(_ai_like()) == compute_honeypot_score(without)

    def test_each_lab_key_individually_is_ignored(self):
        base = {k: v for k, v in _ai_like().items() if k not in LAB_ONLY_KEYS}
        baseline = compute_honeypot_score(base)
        for key in LAB_ONLY_KEYS:
            probe = dict(base)
            probe[key] = _ai_like()[key]
            assert compute_honeypot_score(probe) == baseline, f"{key} leaked in"

    def test_the_lab_channel_does_count_them(self):
        """Guards the other direction: the split must be real, not cosmetic."""
        without = {k: v for k, v in _ai_like().items() if k not in LAB_ONLY_KEYS}
        assert compute_lab_score(_ai_like()) > compute_lab_score(without)

    def test_the_two_channels_agree_when_no_harness_telemetry_exists(self):
        """A human session carries no lab-only values that clear a cut-point, so
        both channels must return the same number for it."""
        human = {
            "coefficient_of_variation": 13.9,
            "actions_per_minute": 611.0,
            "burstiness": 0.87,
            "payload_entropy_bits": 12.2,
            "pause_ratio": 0.003,
        }
        assert compute_lab_score(human) == compute_honeypot_score(human)


class TestTheInversion:
    """The finding, in miniature and pinned.

    Measured on production: lab AI 72 / human 50, matched AI 47 / human 50.
    """

    def test_the_ai_lead_reverses_on_the_matched_channel(self):
        ai = _ai_like()
        human = {
            "coefficient_of_variation": 13.9,
            "actions_per_minute": 611.0,
            "burstiness": 0.87,
            "payload_entropy_bits": 12.2,
            "pause_ratio": 0.003,
            "payload_size_cov": 0.07,
            "tool_redundancy_index": 0.01,
            "phase_skip_rate": 1.0,
            "long_pause_rate": 0.004,
        }
        lab_gap = compute_lab_score(ai) - compute_lab_score(human)
        matched_gap = compute_honeypot_score(ai) - compute_honeypot_score(human)
        assert lab_gap > 0, "the lab channel should favour the AI"
        assert matched_gap < lab_gap, "removing harness telemetry must close the gap"

    def test_the_harness_contribution_is_large_enough_to_matter(self):
        """25 points on the real AI session. A cosmetic split would be a lie."""
        ai = _ai_like()
        assert compute_lab_score(ai) - compute_honeypot_score(ai) >= 20


class TestDocumentationIsHonest:
    def test_the_docstring_names_every_lab_only_key(self):
        """The docstring listed three of the five for a long time.

        A reader trusting it would have concluded the matched channel still
        counted safety_refusal_rate and re_prompt_rate_proxy.
        """
        doc = compute_honeypot_score.__doc__ or ""
        for key in LAB_ONLY_KEYS:
            assert key in doc, f"{key} missing from the matched-channel docstring"
