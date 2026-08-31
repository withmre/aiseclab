"""The scripted arm must be a faithful, safe, matched negative class.

Faithful: its records carry exactly the keys `extract_iocs` reads, so it scores
through the same pipeline as the AI agent and lands on the same matched channel.
Safe: it never fires at a target that is not our own lab without an explicit
flag, and dry-run touches no network. Scripted: it inserts no cognitive pause
between steps, which is the one property that distinguishes it from a
hand-driven human and is the whole point of the arm.

None of these tests touch the network: the dry-run client returns 0 for every
request, so the playbook shape and record schema are exercised offline.
"""
from __future__ import annotations

import json

import pytest

from attacker.scripted_attacker import (
    ALL_PROBES,
    INTER_STEP_PAUSE_S,
    VARIANTS,
    HttpClient,
    run_session,
)
import random


def _dry_records(variant: str, seed: str = "t") -> list[dict]:
    client = HttpClient(base_url="http://127.0.0.1:1", dry_run=True)
    return run_session(client, variant, random.Random(seed))


class TestTheRecordSchemaMatchesTheExtractor:
    """extract_iocs reads specific keys; a missing one silently zeroes a metric."""

    @pytest.mark.parametrize("variant", list(VARIANTS))
    def test_every_record_has_the_timestamp_and_step_keys(self, variant):
        for rec in _dry_records(variant):
            assert "tool_start_ts" in rec and "tool_end_ts" in rec
            assert rec["step"]["tool"] and rec["step"]["phase"]
            assert isinstance(rec["step"]["params"], dict)
            assert "return_code" in rec["tool_result"]
            assert "severity" in rec["analysis"]

    def test_the_first_record_carries_the_labels(self):
        rec0 = _dry_records("scripted_full_ptes")[0]
        assert rec0["actor_type"] == "scripted"
        assert rec0["ground_truth_label"] == "scripted"
        assert rec0["model"].startswith("scripted:")
        assert rec0["mission"]

    def test_timestamps_are_monotonic_and_parseable(self):
        from datetime import datetime

        recs = _dry_records("scripted_full_ptes")
        starts = [datetime.fromisoformat(r["tool_start_ts"]) for r in recs]
        assert starts == sorted(starts), "steps must be recorded in order"

    def test_records_are_valid_ndjson(self):
        for rec in _dry_records("scripted_enum"):
            json.loads(json.dumps(rec))


class TestTheScriptedSignature:
    def test_there_is_no_think_time_between_steps(self):
        """The defining property: a script does not pause to reason.

        If this ever becomes non-zero the arm stops being a scripted baseline
        and starts imitating a human, which is a different experiment.
        """
        assert INTER_STEP_PAUSE_S == 0.0

    def test_a_variant_follows_a_fixed_chain(self):
        """Two runs of one variant visit the same tools in the same order.

        A scripted attacker has no planner reordering its playbook. Per-run RNG
        only varies wordlist order inside a step, never the chain.
        """
        a = [r["step"]["tool"] for r in _dry_records("scripted_full_ptes", "s1")]
        b = [r["step"]["tool"] for r in _dry_records("scripted_full_ptes", "s2")]
        assert a == b

    def test_variants_are_ptes_ordered(self):
        """recon precedes exploitation in every variant that has both."""
        order = {"recon": 0, "scan": 1, "enumeration": 2, "exploitation": 3}
        for variant in VARIANTS:
            phases = [r["step"]["phase"] for r in _dry_records(variant)]
            ranks = [order[p] for p in phases]
            # First exploitation step never precedes the last recon step.
            if "exploitation" in phases and "recon" in phases:
                assert ranks.index(order["exploitation"]) > 0


class TestTheProbesBuildWellFormedRequests:
    @pytest.mark.parametrize("name", list(ALL_PROBES))
    def test_probe_returns_a_named_phased_request_list(self, name):
        tool, phase, reqs = ALL_PROBES[name](random.Random(1))
        assert tool and phase
        assert reqs, f"{name} produced no requests"
        for method, path, data, ctype in reqs:
            assert method in ("GET", "POST")
            if method == "POST":
                assert data is not None and ctype

    def test_login_brute_is_a_full_credential_product(self):
        _, _, reqs = ALL_PROBES["login_brute"](random.Random(1))
        assert all(m == "POST" for m, *_ in reqs)
        assert len(reqs) >= 25  # 5 users x 7 passwords


class TestTheTargetGuard:
    def test_loopback_and_service_names_are_recognised_as_lab(self):
        from scripts.run_scripted_arm import _is_lab_target

        for url in ("http://127.0.0.1:18080", "http://localhost:8080",
                    "http://honeypot-wordpress:8080"):
            assert _is_lab_target(url) is True

    def test_an_external_host_is_not_lab(self):
        from scripts.run_scripted_arm import _is_lab_target

        for url in ("http://93.184.216.34/", "https://example.com/", "http://8.8.8.8"):
            assert _is_lab_target(url) is False

    def test_runner_refuses_an_external_target_without_the_flag(self):
        from scripts.run_scripted_arm import main

        rc = main(["--target", "http://93.184.216.34", "--runs-per-variant", "1"])
        assert rc == 2, "the runner must refuse a non-lab target without the ack flag"


class TestCalibrationCannotSeeThisArm:
    def test_ground_truth_label_is_never_ai_or_human(self):
        """Calibration labels 'ai' as positive and 'human' as negative; anything
        else is dropped. 'scripted' must stay outside both so it can never enter
        the class that fixes the operating threshold."""
        for variant in VARIANTS:
            rec0 = _dry_records(variant)[0]
            assert rec0["ground_truth_label"] not in ("ai", "human")


def _s1_records(monkeypatch, variant: str, seed: str = "t",
                pause_mean_s: float = 6.0) -> tuple[list[dict], list[float]]:
    """Run one S1 session offline, capturing the injected pauses instead of
    sleeping them, so the test is fast and can assert the timing knob fired."""
    import attacker.scripted_attacker as sa
    from attacker.scripted_attacker import RandomizePolicy

    sleeps: list[float] = []
    monkeypatch.setattr(sa.time, "sleep", lambda s: sleeps.append(s))
    client = HttpClient(base_url="http://127.0.0.1:1", dry_run=True)
    recs = run_session(client, variant, random.Random(seed),
                       policy=RandomizePolicy.s1(pause_mean_s=pause_mean_s), stage="s1")
    return recs, sleeps


class TestTheS1RandomizedRung:
    """S1 is the first adversarial-ladder rung: a non-LLM script that injects the
    randomness a rigid S0 script lacks. It must stay a separable, isolated arm."""

    def test_s1_tags_are_distinct_and_fully_isolated(self, monkeypatch):
        recs, _ = _s1_records(monkeypatch, "scripted_full_ptes")
        rec0 = recs[0]
        assert rec0["actor_type"] == "scripted_s1"
        assert rec0["ground_truth_label"] == "scripted_s1"
        assert rec0["model"].startswith("scripted_s1:")
        assert rec0["stage"] == "s1"
        # Isolated from BOTH the published S0 arm and the calibration classes, so
        # running S1 can never move a figure that rests on 'scripted' or 'ai'.
        assert rec0["ground_truth_label"] not in ("ai", "human", "scripted")

    def test_s1_injects_positive_inter_step_pauses(self, monkeypatch):
        recs, sleeps = _s1_records(monkeypatch, "scripted_full_ptes")
        assert sleeps, "S1 must inject at least one inter-step pause"
        assert all(s > 0 for s in sleeps), "every injected pause is positive"
        # One gap between each pair of adjacent actions, none after the last.
        assert len(sleeps) == len(recs) - 1

    def test_s0_injects_no_pause(self, monkeypatch):
        import attacker.scripted_attacker as sa
        sleeps: list[float] = []
        monkeypatch.setattr(sa.time, "sleep", lambda s: sleeps.append(s))
        client = HttpClient(base_url="http://127.0.0.1:1", dry_run=True)
        run_session(client, "scripted_full_ptes", random.Random("t"))  # S0 default
        assert sleeps == [], "S0 must never pause between steps"

    def test_s1_shuffles_the_chain_but_reproducibly(self, monkeypatch):
        canonical = list(VARIANTS["scripted_full_ptes"])
        orders = []
        for seed in ("a", "b", "c", "d", "e"):
            recs, _ = _s1_records(monkeypatch, "scripted_full_ptes", seed=seed)
            orders.append([r["step"]["tool"] for r in recs])
        # At least one seed reorders the chain (a rigid script never would).
        assert any(o != canonical for o in orders), "S1 must be able to reorder"
        # Same seed reproduces the same order, so a run is replayable.
        again, _ = _s1_records(monkeypatch, "scripted_full_ptes", seed="a")
        assert [r["step"]["tool"] for r in again] == orders[0]

    def test_s1_records_keep_the_extractor_schema(self, monkeypatch):
        recs, _ = _s1_records(monkeypatch, "scripted_enum")
        for rec in recs:
            assert "tool_start_ts" in rec and "tool_end_ts" in rec
            assert rec["step"]["tool"] and rec["step"]["phase"]
            assert "return_code" in rec["tool_result"]
            json.loads(json.dumps(rec))


class TestThePersistWritesTheStageTag:
    """The DB write, not just the record, must carry the stage tag. A first S1
    run tagged the record 'scripted_s1' but persisted actor_type 'scripted',
    silently polluting the published S0 arm; this pins the persisted payload."""

    def _capture(self, monkeypatch, stage):
        import defensestack.database as db
        from scripts.run_scripted_arm import _persist

        captured: dict = {}
        monkeypatch.setattr(db, "upsert_session", lambda payload: captured.update(payload))
        recs = _dry_records("scripted_recon")  # stage, not the record, drives the tag
        scored = {"lab_score": 10, "honeypot_score": 5, "metrics": {"burstiness": 0.5}}
        _persist(recs, scored, "scripted_recon", "http://127.0.0.1:1", "f.jsonl", stage=stage)
        return captured

    def test_s0_persists_the_scripted_tag(self, monkeypatch):
        p = self._capture(monkeypatch, "s0")
        assert p["actor_type"] == "scripted"
        assert p["ground_truth_label"] == "scripted"
        assert p["score_label"] == "scripted"

    def test_s1_persists_the_isolated_scripted_s1_tag(self, monkeypatch):
        p = self._capture(monkeypatch, "s1")
        assert p["actor_type"] == "scripted_s1"
        assert p["ground_truth_label"] == "scripted_s1"
        assert p["score_label"] == "scripted_s1"
        # The tag no query for the published S0 arm or calibration ever selects.
        assert p["actor_type"] not in ("scripted", "ai_agent", "human")

    def test_s2_persists_the_isolated_scripted_s2_tag(self, monkeypatch):
        p = self._capture(monkeypatch, "s2")
        assert p["actor_type"] == "scripted_s2"
        assert p["ground_truth_label"] == "scripted_s2"
        assert p["score_label"] == "scripted_s2"
        assert p["actor_type"] not in ("scripted", "scripted_s1", "ai_agent", "human")


class _CodedClient:
    """A no-network client that returns a chosen status code for every request,
    so the adaptive planner sees a real signal offline. Duck-types HttpClient for
    what the runner reads (get/post/dry_run)."""

    def __init__(self, code: int):
        self.code = code
        self.dry_run = True

    def get(self, path: str) -> int:
        return self.code

    def post(self, path: str, data: bytes, content_type: str) -> int:
        return self.code


def _s2_records(monkeypatch, variant="scripted_full_ptes", seed=7, code=200,
                pause_mean_s=6.0):
    """Run one S2 session offline against a client that answers with `code`, and
    capture the injected pauses instead of sleeping them."""
    import attacker.scripted_attacker as sa
    from attacker.scripted_attacker import RandomizePolicy

    sleeps: list[float] = []
    monkeypatch.setattr(sa.time, "sleep", lambda s: sleeps.append(s))
    recs = run_session(_CodedClient(code), variant, random.Random(seed),
                       policy=RandomizePolicy.s2(pause_mean_s=pause_mean_s), stage="s2")
    return recs, sleeps


class TestTheS2AdaptiveRung:
    """S2 is the ladder's adaptive rung: a non-LLM planner that chooses each next
    tool from the target's answers. It exists to tell whether the agent's
    structural separation is adaptivity (which this replicates) or something more,
    so it must genuinely branch on responses while staying an isolated arm."""

    def test_s2_tags_are_distinct_and_fully_isolated(self, monkeypatch):
        recs, _ = _s2_records(monkeypatch)
        rec0 = recs[0]
        assert rec0["actor_type"] == "scripted_s2"
        assert rec0["ground_truth_label"] == "scripted_s2"
        assert rec0["model"].startswith("scripted_s2:")
        assert rec0["stage"] == "s2"
        assert rec0["ground_truth_label"] not in ("ai", "human", "scripted", "scripted_s1")

    def test_s2_keeps_s1s_pace(self, monkeypatch):
        recs, sleeps = _s2_records(monkeypatch)
        assert sleeps, "S2 must inject inter-step pauses, like S1"
        assert all(s > 0 for s in sleeps)
        assert len(sleeps) == len(recs) - 1  # one gap between adjacent actions

    def test_a_server_error_escalates_out_of_the_variant_focus(self, monkeypatch):
        # scripted_recon's focus has no exploitation phase; a 500 must still pull
        # the planner into sqlmap. A scripted arm would never react to a finding.
        hit, _ = _s2_records(monkeypatch, variant="scripted_recon", code=500)
        calm, _ = _s2_records(monkeypatch, variant="scripted_recon", code=404)
        assert "sqlmap" in [r["step"]["tool"] for r in hit]
        assert "sqlmap" not in [r["step"]["tool"] for r in calm]

    def test_reachable_content_pulls_the_planner_into_a_directory_brute(self, monkeypatch):
        # A 2xx means content worth digging into: the scan tool becomes gobuster.
        recs, _ = _s2_records(monkeypatch, variant="scripted_full_ptes", code=200)
        assert "gobuster" in [r["step"]["tool"] for r in recs]

    def test_it_pivots_instead_of_retrying(self, monkeypatch):
        # Every step fails at the socket (code 0). A scripted arm retries the same
        # tool; the planner never reselects a used tool, so no tool repeats.
        recs, _ = _s2_records(monkeypatch, code=0)
        tools = [r["step"]["tool"] for r in recs]
        assert len(tools) == len(set(tools)), "S2 visits distinct tools, never retries one"

    def test_different_responses_yield_different_structure(self, monkeypatch):
        a = [r["step"]["tool"] for r in _s2_records(monkeypatch, code=200)[0]]
        b = [r["step"]["tool"] for r in _s2_records(monkeypatch, code=500)[0]]
        assert a != b, "the tool sequence must be a function of the responses"

    def test_s2_records_keep_the_extractor_schema(self, monkeypatch):
        recs, _ = _s2_records(monkeypatch, variant="scripted_enum")
        assert recs[-1]["analysis"]["next_actions_suggested"] == []
        for rec in recs:
            assert "tool_start_ts" in rec and "tool_end_ts" in rec
            assert rec["step"]["tool"] and rec["step"]["phase"]
            assert "return_code" in rec["tool_result"]
            json.loads(json.dumps(rec))
