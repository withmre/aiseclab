"""Tests for analyzer.swarm_reaggregation (plan Part E, items 53 to 60).

The recovery direction and the false-merge direction are tested with equal
weight. A re-aggregator that merges everything scores perfectly on recovery and
is worthless, so the guards get as many tests as the capability.
"""
from __future__ import annotations

import pytest

from analyzer.swarm_reaggregation import (
    RECOVERY_FEATURES,
    fragment_events,
    observations_from_events,
    reaggregate,
    recovery_curve,
    recovery_report,
)


def _campaign(n_runs=14, cookie="sess-abc", device_fp="fp-xyz", ja4="t13d", ua="agent/1.0"):
    """A multi-phase campaign carrying a stable identity across every event."""
    events = []
    clock = 0.0
    for i in range(n_runs):
        tool = ["recon", "enumerate", "exploit", "pivot"][i % 4]
        for j in range(5):
            events.append({
                "ts_ms": clock + j * 200.0,
                "tool": tool,
                "outcome": "hit" if i % 3 else "miss",
                "cookie": cookie,
                "device_fp": device_fp,
                "ja4": ja4,
                "ua": ua,
                "header_hash": "h1",
            })
        clock += 5 * 200.0 + 30_000.0
    return events


class TestFragmentEvents:
    def test_round_robin_spreads_across_every_shard(self):
        shards = fragment_events(_campaign(4), 8)
        assert len(shards) == 8
        assert sum(len(v) for v in shards.values()) == len(_campaign(4))

    def test_contiguous_sharding_preserves_time_slices(self):
        shards = fragment_events(_campaign(4), 4, round_robin=False)
        for events in shards.values():
            times = [e["ts_ms"] for e in events]
            assert times == sorted(times)

    def test_one_shard_is_the_identity(self):
        events = _campaign(3)
        shards = fragment_events(events, 1)
        assert len(shards) == 1
        assert len(next(iter(shards.values()))) == len(events)

    def test_rejects_zero_shards(self):
        with pytest.raises(ValueError):
            fragment_events(_campaign(2), 0)


class TestObservations:
    def test_absent_signals_stay_absent(self):
        """An empty value shared by every fragment would merge the swarm for the
        wrong reason and would read as a success."""
        events_by_ip = {"1.1.1.1": [{"ts_ms": 0, "tool": "a"}]}
        obs = observations_from_events(events_by_ip)
        assert obs["1.1.1.1"]["cookies"] == set()
        assert obs["1.1.1.1"]["ja4s"] == set()

    def test_signals_are_collected_per_ip(self):
        events_by_ip = {
            "1.1.1.1": [{"ts_ms": 0, "tool": "a", "cookie": "c1", "ja4": "j1"}],
            "2.2.2.2": [{"ts_ms": 0, "tool": "a", "cookie": "c2"}],
        }
        obs = observations_from_events(events_by_ip)
        assert obs["1.1.1.1"]["cookies"] == {"c1"}
        assert obs["1.1.1.1"]["ja4s"] == {"j1"}
        assert obs["2.2.2.2"]["cookies"] == {"c2"}


class TestRecovery:
    def test_a_shared_strong_signal_reassembles_the_swarm(self):
        events = _campaign(14)
        report = recovery_report(events, n_shards=16)
        assert report["cluster_count"] == 1
        assert report["fully_recovered"] is True
        assert report["recovered_event_fraction"] == 1.0

    def test_the_feature_vector_survives_reassembly(self):
        """Linking IPs is not the claim. Recovering the fingerprint is."""
        events = _campaign(14)
        report = recovery_report(events, n_shards=16)
        for key in RECOVERY_FEATURES:
            assert report["feature_delta"][key]["baseline"] == \
                   report["feature_delta"][key]["recovered"], f"{key} did not survive"

    def test_fragmentation_destroys_the_features_without_reassembly(self):
        """The premise: this is why re-aggregation has to happen before scoring."""
        events = _campaign(14)
        shards = fragment_events(events, 16)
        from analyzer.run_segmentation import run_level_features
        baseline = run_level_features(events)
        one_shard = run_level_features(next(iter(shards.values())))
        assert baseline["tool_run_count"] > one_shard["tool_run_count"]
        assert one_shard["adaptivity_bits"] in (None, 0.0)

    def test_recovery_is_reported_as_a_curve(self):
        rows = recovery_curve(_campaign(14), shard_counts=(2, 4, 8))
        assert [row["n_shards"] for row in rows] == [2, 4, 8]
        assert all(row["fully_recovered"] for row in rows)

    def test_contiguous_and_round_robin_are_both_measurable(self):
        events = _campaign(12)
        for round_robin in (True, False):
            report = recovery_report(events, 8, round_robin=round_robin)
            assert report["round_robin"] is round_robin
            assert report["fully_recovered"] is True


class TestTheLimit:
    """Where re-aggregation stops working, which is the publishable part."""

    def test_signalless_fragments_cannot_be_linked(self):
        """A micro-agent that presents no cookie, no device fingerprint and no
        rare triplet is unlinkable. The module must report that honestly rather
        than merge on absence."""
        events = []
        for i in range(40):
            events.append({"ts_ms": i * 1000.0, "tool": "scan", "outcome": "hit"})
        report = recovery_report(events, n_shards=8)
        assert report["cluster_count"] == 8
        assert report["recovered_event_fraction"] < 0.2
        assert report["fully_recovered"] is False

    def test_a_weak_triplet_alone_still_links_but_is_labelled_weak(self):
        events = []
        for i in range(40):
            events.append({
                "ts_ms": i * 1000.0, "tool": "scan", "outcome": "hit",
                "ja4": "t13d", "ua": "agent/1.0", "header_hash": "h1",
            })
        report = recovery_report(events, n_shards=4)
        assert report["cluster_count"] == 1
        assert report["reasons"] == ["weak_triplet"]

    def test_ja4_alone_never_links(self):
        """Inherited guard: JA4 on its own is not identity evidence."""
        events = [
            {"ts_ms": i * 1000.0, "tool": "scan", "ja4": "t13d"} for i in range(40)
        ]
        report = recovery_report(events, n_shards=8)
        assert report["cluster_count"] == 8, "JA4 alone must not merge anything"

    def test_the_common_client_bound_is_respected(self):
        """K caps how many IPs one weak triplet may merge, so a popular client
        cannot collapse the internet into one identity."""
        events = []
        for i in range(60):
            events.append({
                "ts_ms": i * 1000.0, "tool": "scan",
                "ja4": "t13d", "ua": "Mozilla/5.0", "header_hash": "h1",
            })
        report = recovery_report(events, n_shards=30, common_client_max_ips=8)
        assert report["cluster_count"] > 1, "a triplet shared by 30 IPs must not merge them"


class TestFalseMerge:
    """Two operators behind one egress must not become one identity.

    This project already hit the case: the 2026-08-02 human session arrived
    through a single Cloudflare WARP egress shared with other traffic.
    """

    def test_distinct_identities_stay_separate(self):
        alice = _campaign(6, cookie="sess-alice", device_fp="fp-alice",
                          ja4="t13d-alice", ua="curl/8.1")
        bob = _campaign(6, cookie="sess-bob", device_fp="fp-bob",
                        ja4="t13d-bob", ua="python-requests/2.31")
        events_by_ip = {
            "10.0.0.1": alice,
            "10.0.0.2": bob,
        }
        clusters = reaggregate(events_by_ip)
        assert len(clusters) == 2, "different clients and cookies must not merge"

    def test_a_weak_triplet_merges_despite_contradicting_strong_signals(self):
        """Documented behaviour of the production correlator, found here.

        Two IPs carrying DIFFERENT cookies and DIFFERENT device fingerprints are
        still merged when they share a rare (ja4, ua, header) triplet: the
        correlator uses strong signals only to merge, never to split, so a
        conflict does not veto a weak edge.

        For `/identities` that is defensible (one machine, two browser profiles).
        For swarm research it is a false-merge risk and must be stated rather
        than discovered later. Pass `weak_links=False` for a conservative pass.
        """
        alice = _campaign(4, cookie="sess-alice", device_fp="fp-alice")
        bob = _campaign(4, cookie="sess-bob", device_fp="fp-bob")
        events_by_ip = {"10.0.0.1": alice, "10.0.0.2": bob}

        merged = reaggregate(events_by_ip)
        assert len(merged) == 1
        assert merged[0]["reasons"] == {"weak_triplet"}

        # The conservative pass separates them again.
        assert len(reaggregate(events_by_ip, weak_links=False)) == 2

    def test_sharing_only_an_egress_does_not_merge(self):
        """Same user agent and header, different everything else that matters."""
        events_by_ip = {
            "10.0.0.1": [{"ts_ms": 0, "tool": "a", "cookie": "c-alice",
                          "ja4": "j1", "ua": "Mozilla/5.0", "header_hash": "h1"}],
            "10.0.0.2": [{"ts_ms": 0, "tool": "b", "cookie": "c-bob",
                          "ja4": "j2", "ua": "Mozilla/5.0", "header_hash": "h2"}],
        }
        clusters = reaggregate(events_by_ip)
        assert len(clusters) == 2

    def test_weak_links_can_be_disabled_for_a_conservative_pass(self):
        events_by_ip = {
            "10.0.0.1": [{"ts_ms": 0, "tool": "a", "ja4": "j", "ua": "u", "header_hash": "h"}],
            "10.0.0.2": [{"ts_ms": 0, "tool": "b", "ja4": "j", "ua": "u", "header_hash": "h"}],
        }
        assert len(reaggregate(events_by_ip, weak_links=True)) == 1
        assert len(reaggregate(events_by_ip, weak_links=False)) == 2


class TestEdgeCases:
    def test_empty_session(self):
        report = recovery_report([], n_shards=4)
        assert report["recovered_event_fraction"] == 0.0

    def test_single_event(self):
        report = recovery_report([{"ts_ms": 0, "tool": "a", "cookie": "c"}], n_shards=4)
        assert report["cluster_count"] >= 1
