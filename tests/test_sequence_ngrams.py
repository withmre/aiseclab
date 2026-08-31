"""Tests for analyzer.sequence_ngrams (plan Part D, items 43 to 52).

Two of these carry the design, not just the code:

  - `test_two_different_single_tool_scans_look_alike` pins the alphabet choice.
    Both sessions are "one scan"; if their profiles diverge, the alphabet has
    drifted back toward the raw request stream, which is the failure Part D
    exists to avoid.
  - `test_the_profile_survives_retiming` is the reason Part D was promoted:
    Part G proved the segmentation family is evadable by pacing, and this
    family must not be.
"""
from __future__ import annotations

import math

import pytest

from analyzer.mimicry_evaluation import apply_mimicry
from analyzer.sequence_ngrams import (
    END,
    START,
    cosine,
    fit_idf,
    ngrams,
    sequence_profile,
    tfidf_vector,
    tool_sequence,
)


def _scan(tool, n=500, step=98.0, start=0.0):
    """A single-tool burst: one symbol, thousands of requests."""
    return [{"ts_ms": start + i * step, "tool": tool} for i in range(n)]


def _campaign(start=0.0):
    events = []
    clock = start
    for tool in ("nmap", "whatweb", "gobuster", "sqlmap", "curl", "sqlmap", "curl"):
        events.extend(_scan(tool, n=8, step=200.0, start=clock))
        clock += 8 * 200.0 + 30_000.0
    return events


class TestToolSequence:
    def test_consecutive_duplicates_collapse(self):
        """4614 dirb requests are one symbol in the operator's story."""
        assert tool_sequence(_scan("dirb", 500)) == ["dirb"]

    def test_a_relaunch_after_another_tool_is_a_new_symbol(self):
        events = _scan("dirb", 5) + _scan("nmap", 5, start=10_000) + _scan("dirb", 5, start=20_000)
        assert tool_sequence(events) == ["dirb", "nmap", "dirb"]

    def test_events_are_ordered_first(self):
        events = list(reversed(_scan("dirb", 3) + _scan("nmap", 3, start=5000)))
        assert tool_sequence(events) == ["dirb", "nmap"]

    def test_case_is_normalised(self):
        events = _scan("Nmap", 2) + _scan("nmap", 2, start=5000)
        assert tool_sequence(events) == ["nmap"]

    def test_coarsening_maps_tools_to_families(self):
        events = _scan("gobuster", 2) + _scan("ffuf", 2, start=5000)
        assert tool_sequence(events, coarsen=True) == ["content"]

    def test_unknown_tools_coarsen_to_other(self):
        assert tool_sequence(_scan("weirdtool", 2), coarsen=True) == ["other"]

    def test_unparseable_timestamps_are_dropped(self):
        events = [{"ts_ms": "x", "tool": "a"}] + _scan("dirb", 3)
        assert tool_sequence(events) == ["dirb"]


class TestNgrams:
    def test_boundaries_are_padded(self):
        grams = ngrams(["a", "b"], n=2)
        assert grams[0] == f"{START}>a"
        assert grams[-1] == f"b>{END}"

    def test_padding_can_be_disabled(self):
        assert ngrams(["a", "b"], n=2, pad=False) == ["a>b"]

    def test_trigrams(self):
        assert ngrams(["a", "b", "c"], n=3, pad=False) == ["a>b>c"]

    def test_empty_sequence(self):
        assert ngrams([], n=2) == []

    def test_rejects_n_below_one(self):
        with pytest.raises(ValueError):
            ngrams(["a"], n=0)


class TestIdfAndVectors:
    def test_idf_is_higher_for_rarer_ngrams(self):
        corpus = [["a", "b"]] * 9 + [["a", "z"]]
        idf = fit_idf(corpus, n=2)
        assert idf["a>z"] > idf["a>b"]

    def test_empty_corpus(self):
        assert fit_idf([], n=2) == {}

    def test_vectors_are_l2_normalised(self):
        idf = fit_idf([["a", "b", "c"], ["a", "d"]], n=2)
        vector = tfidf_vector(["a", "b", "c"], idf, n=2)
        norm = math.sqrt(sum(v * v for v in vector.values()))
        assert norm == pytest.approx(1.0, abs=1e-4)

    def test_identical_sequences_have_cosine_one(self):
        idf = fit_idf([["a", "b"], ["c", "d"]], n=2)
        v = tfidf_vector(["a", "b"], idf, n=2)
        assert cosine(v, v) == pytest.approx(1.0, abs=1e-4)

    def test_disjoint_sequences_have_cosine_zero(self):
        idf = fit_idf([["a", "b"], ["c", "d"]], n=2)
        assert cosine(tfidf_vector(["a", "b"], idf), tfidf_vector(["c", "d"], idf)) == 0.0

    def test_unseen_ngrams_get_the_maximum_weight_not_dropped(self):
        """Novelty is informative; silently dropping it makes an unfamiliar
        session look ordinary."""
        idf = fit_idf([["a", "b"]], n=2)
        vector = tfidf_vector(["x", "y"], idf, n=2)
        assert vector, "an all-unseen sequence must still produce a vector"


class TestAlphabetChoice:
    def test_two_different_single_tool_scans_look_alike(self):
        """The design pinned as a test (plan item 50).

        dirb and ffuf are different tools but the same ACT: one content scan.
        If their profiles diverge, the alphabet has drifted back toward the raw
        request stream and Part D has reinvented the problem it exists to fix.
        """
        a = sequence_profile(_scan("dirb", 500), coarsen=True)
        b = sequence_profile(_scan("ffuf", 500), coarsen=True)
        assert a == b

    def test_a_campaign_is_distinguishable_from_a_single_scan(self):
        scan = sequence_profile(_scan("dirb", 500), coarsen=True)
        campaign = sequence_profile(_campaign(), coarsen=True)
        assert campaign["distinct_symbols"] > scan["distinct_symbols"]
        assert campaign["ngram_entropy"] > (scan["ngram_entropy"] or 0.0)

    def test_a_huge_wordlist_does_not_dominate_the_profile(self):
        """4614 dirb requests must not outweigh the rest of the session."""
        short = sequence_profile(_scan("dirb", 10) + _scan("nmap", 10, start=99_000))
        long = sequence_profile(_scan("dirb", 5000) + _scan("nmap", 10, start=999_000))
        assert short == long


class TestProfile:
    def test_repetition_shows_in_the_ratio(self):
        alternating = ["a", "b"] * 20
        events = [{"ts_ms": i * 1000.0, "tool": t} for i, t in enumerate(alternating)]
        profile = sequence_profile(events)
        assert profile["repetition_ratio"] > 0.8

    def test_empty_session_returns_none_not_zero(self):
        profile = sequence_profile([])
        assert profile["ngram_entropy"] is None
        assert profile["top_ngram_share"] is None

    def test_a_one_symbol_session_describes_the_padding_and_is_refused(self):
        """Regression from re-reading the day's work.

        One symbol pads to `^>a` and `a>$`: two distinct bigrams, entropy 1.0
        bit, repetition ratio 0.0. Those are confident-looking numbers about
        nothing, and they used to ship. Every other family in this cycle guards
        a minimum; this one did not.
        """
        profile = sequence_profile(_scan("dirb", 500))
        assert profile["ngram_entropy"] is None
        assert profile["repetition_ratio"] is None
        assert "MIN_SYMBOLS_FOR_PROFILE" in profile["note"]

    def test_the_counts_still_ship_below_the_minimum(self):
        """Absent statistics, present facts: how many symbols there were is
        knowable even when their distribution is not."""
        profile = sequence_profile(_scan("dirb", 500))
        assert profile["sequence_length"] == 1
        assert profile["distinct_symbols"] == 1

    def test_oov_rate_only_when_an_idf_is_supplied(self):
        assert sequence_profile(_campaign())["oov_rate"] is None
        idf = fit_idf([tool_sequence(_campaign())], n=2)
        assert sequence_profile(_campaign(), idf=idf)["oov_rate"] == 0.0

    def test_oov_rate_flags_a_wholly_unfamiliar_sequence(self):
        idf = fit_idf([["nmap", "sqlmap"]], n=2)
        profile = sequence_profile(_scan("weirdtool", 5) + _scan("otherthing", 5, start=9e5),
                                   idf=idf)
        assert profile["oov_rate"] == 1.0


class TestTimingInvariance:
    def test_the_profile_survives_retiming(self):
        """Why Part D was promoted over Part C.

        Part G proved the segmentation family moves under pacing alone
        (tool_run_count 24 to 2311 on the real human session). This family must
        not, or there is no robust direction left.
        """
        events = _campaign()
        baseline = sequence_profile(events)
        for level in (1, 2):
            assert sequence_profile(apply_mimicry(events, level)) == baseline

    def test_the_symbol_sequence_itself_is_unchanged(self):
        events = _campaign()
        baseline = tool_sequence(events)
        for level in (1, 2):
            assert tool_sequence(apply_mimicry(events, level)) == baseline

    def test_tfidf_vectors_survive_retiming(self):
        events = _campaign()
        idf = fit_idf([tool_sequence(events), tool_sequence(_scan("dirb", 5))], n=2)
        baseline = tfidf_vector(tool_sequence(events), idf)
        retimed = tfidf_vector(tool_sequence(apply_mimicry(events, 2)), idf)
        assert cosine(baseline, retimed) == pytest.approx(1.0, abs=1e-4)


class TestLeakageGuard:
    def test_idf_fitted_on_train_does_not_see_test_ngrams(self):
        """Fitting document frequencies on the whole corpus before splitting is
        the pattern that got a published clinical model retracted."""
        train = [["nmap", "sqlmap"], ["nmap", "curl"]]
        test = [["gobuster", "hydra"]]
        idf = fit_idf(train, n=2)
        assert not any("gobuster" in gram for gram in idf)
        # And the test document still scores, via the unseen-gram default.
        assert sequence_profile(
            _scan("gobuster", 3) + _scan("hydra", 3, start=9e5), idf=idf
        )["oov_rate"] == 1.0
