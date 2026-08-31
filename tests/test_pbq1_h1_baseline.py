"""Guards on the PBQ1 tier-H1 comparison.

The H1 baseline is the first PBQ1 negative class with real n, so it is also the
first place where a subtle asymmetry between the two arms would turn into a
published claim. Three failure modes are specifically pinned here, because each
one produces a plausible number rather than an error:

  1. A window-dependent feature leaking into the verdict. `actions_per_minute`
     separates the arms almost perfectly, and it separates them because an IP
     profile spans 29 hours and a session spans 11 minutes. If it ever counts
     toward the verdict, the report announces a behavioural result that is
     arithmetic.
  2. The estimator floors drifting apart. Both arms call the *same* functions
     from `ioc_extractor`, but under different guards. A burstiness computed
     from 2 points on one arm and 10 on the other differs by estimator noise.
  3. The shared-subspace fraction going stale. It is 6 of 35 today; if the
     scorer grows and the denominator is not updated, every published coverage
     figure overstates what the comparison saw.
"""
from __future__ import annotations

import random

import pytest

from analyzer.pbq1_h1_baseline import (
    MATCHED_CHANNEL_KEYS,
    MIN_EVENTS,
    SCALE_FREE,
    SHARED_FEATURES,
    WINDOW_DEPENDENT,
    compare,
    eligible,
    feature_separation,
    is_lab_address,
    length_matched,
    subspace_coverage,
    verdict,
    within_band,
)


class TestTheSharedSubspaceIsHonestlySized:
    def test_denominator_matches_the_scorer(self):
        """6-of-35 is published; 35 must be what the scorer actually has."""
        from scripts.emit_rubric_block import collect

        terms, _ = collect()
        matched = {k for t in terms if not t["lab"] for k in t["keys"]}
        assert MATCHED_CHANNEL_KEYS == len(matched), (
            f"MATCHED_CHANNEL_KEYS is {MATCHED_CHANNEL_KEYS} but the scorer's matched "
            f"channel now has {len(matched)} keys; the published coverage fraction "
            "is wrong until this is updated"
        )

    def test_every_shared_feature_is_actually_in_the_matched_channel(self):
        """A 'shared' feature the scorer does not read is not evidence."""
        from scripts.emit_rubric_block import collect

        terms, _ = collect()
        matched = {k for t in terms if not t["lab"] for k in t["keys"]}
        for canonical in SHARED_FEATURES.values():
            assert canonical in matched, f"{canonical} is not a matched-channel feature"

    def test_coverage_is_reported_not_implied(self):
        cov = subspace_coverage()
        assert cov["shared_features"] == len(SHARED_FEATURES)
        assert 0 < cov["coverage"] < 1
        assert cov["coverage"] == round(len(SHARED_FEATURES) / MATCHED_CHANNEL_KEYS, 4)

    def test_families_partition_the_subspace(self):
        """Every shared feature is classified; none is silently unclassified."""
        classified = set(SCALE_FREE) | set(WINDOW_DEPENDENT)
        assert classified == set(SHARED_FEATURES.values())
        assert not (set(SCALE_FREE) & set(WINDOW_DEPENDENT))


class TestWindowDependentFeaturesCannotReachTheVerdict:
    def test_a_perfectly_separating_rate_feature_does_not_make_the_verdict(self):
        """The exact failure mode: apm separates, and it separates for free.

        Built so `actions_per_minute` is perfectly separating while every
        scale-free feature is pure noise. A verdict that reads "separates" here
        would be reporting the observation window.
        """
        rng = random.Random(7)
        ai = {c: [rng.gauss(0, 1) for _ in range(200)] for c in SCALE_FREE}
        h1 = {c: [rng.gauss(0, 1) for _ in range(200)] for c in SCALE_FREE}
        ai["actions_per_minute"] = [100.0 + i for i in range(200)]
        h1["actions_per_minute"] = [0.01 * i for i in range(200)]
        ai["pause_ratio"] = [0.9] * 200
        h1["pause_ratio"] = [0.1] * 200

        out = compare(ai, h1, iterations=300)
        assert out["per_feature"]["actions_per_minute"]["auc"] == pytest.approx(1.0, abs=1e-6)
        assert out["per_feature"]["actions_per_minute"]["readable_as_behaviour"] is False
        assert out["verdict"]["h1_separates_on_behaviour"] is False, (
            "a window-dependent feature reached the verdict: the report would "
            "publish an arithmetic artifact as behaviour"
        )
        assert "actions_per_minute" in out["verdict"]["window_dependent_excluded"]

    def test_a_real_scale_free_separation_is_reported(self):
        """The control: the guard must not simply suppress every result."""
        rng = random.Random(11)
        ai = {c: [rng.gauss(0, 1) for _ in range(200)] for c in SCALE_FREE}
        h1 = {c: [rng.gauss(0, 1) for _ in range(200)] for c in SCALE_FREE}
        ai["burstiness"] = [rng.gauss(5, 0.5) for _ in range(200)]
        h1["burstiness"] = [rng.gauss(0, 0.5) for _ in range(200)]
        ai["actions_per_minute"] = [1.0] * 200
        h1["actions_per_minute"] = [1.0] * 200
        ai["pause_ratio"] = [0.5] * 200
        h1["pause_ratio"] = [0.5] * 200

        out = compare(ai, h1, iterations=300)
        assert out["verdict"]["h1_separates_on_behaviour"] is True
        assert out["verdict"]["strongest_feature"] == "burstiness"

    def test_verdict_counts_only_scale_free_features(self):
        per_feature = {
            "burstiness": {"permutation_p": 0.001, "auc": 0.9, "separation": 0.8},
            "coefficient_of_variation": {"permutation_p": 0.4, "auc": 0.52, "separation": 0.04},
            "lag1_autocorrelation": {"permutation_p": 0.9, "auc": 0.5, "separation": 0.0},
            "hurst_exponent": {"permutation_p": 0.7, "auc": 0.51, "separation": 0.02},
            "actions_per_minute": {"permutation_p": 0.0001, "auc": 1.0, "separation": 1.0},
            "pause_ratio": {"permutation_p": 0.0001, "auc": 1.0, "separation": 1.0},
        }
        v = verdict(per_feature)
        assert v["n_scale_free_features"] == 4
        assert v["separating_features"] == ["burstiness"]
        assert v["strongest_feature"] == "burstiness"


class TestTheSampleFloorsAreSymmetric:
    def test_floor_is_the_stricter_of_the_two_arms(self):
        """Pinned against the guards actually in the two source modules.

        AI side (`ioc_extractor.extract_iocs`): hurst n>=10, burstiness n>=5,
        acf1 n>=3. External side (`external_ai_detector`): hurst >=8
        (_MIN_SAMPLES_TIMING), burstiness >=2, acf1 >=3.
        """
        assert MIN_EVENTS["hurst_exponent"] == 10
        assert MIN_EVENTS["burstiness"] == 5
        assert MIN_EVENTS["lag1_autocorrelation"] == 3

    def test_underpowered_estimates_are_dropped_on_both_arms(self):
        values = [0.1, 0.2, 0.3, 0.4]
        counts = [2, 4, 5, 50]
        kept = eligible(values, counts, "burstiness")
        assert kept == [0.3, 0.4], "burstiness below 5 events must not be compared"

    def test_missing_event_count_drops_the_row(self):
        """Unknown n cannot be assumed adequate."""
        assert eligible([0.5, 0.6], [None, 20], "burstiness") == [0.6]

    def test_non_finite_values_never_survive(self):
        assert eligible([float("nan"), float("inf"), 0.5], [99, 99, 99], "burstiness") == [0.5]

    def test_the_external_floor_alone_would_have_admitted_more(self):
        """Proves the guard bites: the looser floor keeps rows this one drops."""
        values = [0.1, 0.2, 0.3]
        counts = [2, 3, 9]
        strict = eligible(values, counts, "burstiness")
        loose = [v for v, n in zip(values, counts) if n >= 2]
        assert len(loose) > len(strict)


class TestTheLengthMatchedCheckIsTheClaim:
    """The confound that actually bit: H1 series are shorter than sessions.

    Measured on the real corpus, `burstiness` separates at AUC 0.61 (p<1e-4)
    and drops to 0.53 (p 0.14) once both arms are held to 10-90 events. A report
    that headlined the first number would be publishing series length. These
    tests pin the machinery that caught it.
    """

    def test_a_length_driven_separation_is_marked_as_not_surviving(self):
        full = {"burstiness": {"auc": 0.61, "permutation_p": 0.0001}}
        band = {"burstiness": {"auc": 0.53, "permutation_p": 0.14, "n_ai": 1227, "n_h1": 333}}
        out = length_matched(full, band, (10, 90))
        assert out["survivors"] == []
        assert out["per_feature"]["burstiness"]["survives"] is False
        assert "not significant" in out["per_feature"]["burstiness"]["reason"]

    def test_a_real_separation_survives(self):
        full = {"lag1_autocorrelation": {"auc": 0.888, "permutation_p": 0.0001}}
        band = {"lag1_autocorrelation": {"auc": 0.8885, "permutation_p": 0.0001,
                                         "n_ai": 1227, "n_h1": 333}}
        out = length_matched(full, band, (10, 90))
        assert out["survivors"] == ["lag1_autocorrelation"]
        assert out["per_feature"]["lag1_autocorrelation"]["reason"] == "holds"

    def test_significant_but_tiny_is_not_called_a_separation(self):
        """The hurst case: p=0.0002 at n>1500, AUC 0.43. Real, and too small.

        At these sample sizes a permutation p-value certifies effects nobody
        could act on, so significance alone must not promote a feature.
        """
        full = {"hurst_exponent": {"auc": 0.4392, "permutation_p": 0.0008}}
        band = {"hurst_exponent": {"auc": 0.4327, "permutation_p": 0.0002,
                                   "n_ai": 1227, "n_h1": 323}}
        out = length_matched(full, band, (10, 90))
        assert out["survivors"] == []
        row = out["per_feature"]["hurst_exponent"]
        assert row["significant_in_band"] is True
        assert row["survives"] is False
        assert "floor" in row["reason"]

    def test_a_direction_flip_is_not_a_separation(self):
        full = {"burstiness": {"auc": 0.75, "permutation_p": 0.0001}}
        band = {"burstiness": {"auc": 0.25, "permutation_p": 0.0001, "n_ai": 100, "n_h1": 100}}
        out = length_matched(full, band, (10, 90))
        assert out["survivors"] == []
        assert "direction flips" in out["per_feature"]["burstiness"]["reason"]

    def test_window_dependent_features_are_not_even_checked(self):
        full = {
            "actions_per_minute": {"auc": 0.99, "permutation_p": 0.0001},
            "burstiness": {"auc": 0.61, "permutation_p": 0.0001},
        }
        band = {
            "actions_per_minute": {"auc": 0.99, "permutation_p": 0.0001, "n_ai": 9, "n_h1": 9},
            "burstiness": {"auc": 0.62, "permutation_p": 0.0001, "n_ai": 9, "n_h1": 9},
        }
        out = length_matched(full, band, (10, 90))
        assert "actions_per_minute" not in out["per_feature"]

    def test_the_reading_reports_the_matched_count_not_the_raw_one(self):
        """The exact wording failure: 3 of 4 raw, 1 of 4 matched."""
        full = {
            "lag1_autocorrelation": {"auc": 0.888, "permutation_p": 0.0001},
            "burstiness": {"auc": 0.61, "permutation_p": 0.0001},
            "hurst_exponent": {"auc": 0.4392, "permutation_p": 0.0008},
            "coefficient_of_variation": {"auc": 0.5112, "permutation_p": 0.24},
        }
        band = {
            "lag1_autocorrelation": {"auc": 0.8885, "permutation_p": 0.0001, "n_ai": 1227, "n_h1": 333},
            "burstiness": {"auc": 0.5265, "permutation_p": 0.139, "n_ai": 1227, "n_h1": 333},
            "hurst_exponent": {"auc": 0.4327, "permutation_p": 0.0002, "n_ai": 1227, "n_h1": 323},
            "coefficient_of_variation": {"auc": 0.5265, "permutation_p": 0.139, "n_ai": 1227, "n_h1": 333},
        }
        reading = length_matched(full, band, (10, 90))["reading"]
        assert "1 of 4" in reading
        assert "3 of 4" not in reading
        assert "H2" in reading

    def test_an_empty_result_says_so_rather_than_going_quiet(self):
        full = {"burstiness": {"auc": 0.61, "permutation_p": 0.0001}}
        band = {"burstiness": {"auc": 0.51, "permutation_p": 0.6, "n_ai": 10, "n_h1": 10}}
        reading = length_matched(full, band, (10, 90))["reading"]
        assert "None of the" in reading and "not distinguishable" in reading


class TestThePaperMatchesTheArtifact:
    """Section 2.7 of the paper is hand-written and cites artifact figures.

    `test_published_figures.py` only guards numbers between the `results:`
    markers, which is exactly how `5 sur 23` once survived a green suite in the
    executive summary. This section sits outside those markers, so it gets its
    own guard rather than inheriting a gap that has already bitten once.
    """

    @staticmethod
    def _artifact():
        import json
        import pathlib

        from project_paths import DATA_DIR

        path = pathlib.Path(DATA_DIR) / "pbq1_h1_baseline_report.json"
        if not path.exists():
            pytest.skip("pbq1_h1_baseline_report.json not present on this host")
        return json.loads(path.read_text(encoding="utf-8"))

    @staticmethod
    def _section():
        import pathlib

        doc = pathlib.Path(__file__).resolve().parent.parent / "docs" / "phase1_findings.md"
        text = doc.read_text(encoding="utf-8")
        start = text.find("### 2.7")
        assert start != -1, "section 2.7 (niveau H1) is gone from the paper"
        end = text.find("\n## ", start)
        return text[start : end if end != -1 else len(text)]

    def test_the_paper_reports_the_protocol_control(self):
        """The confound that overturned the headline must stay on the page.

        Measured 2026-08-07: lag1_autocorrelation reads AUC 0.8846 (p < 1e-4)
        against the ssh-heavy H1 arm and 0.4916 (p 0.88) once H1 is restricted
        to the honeypot, the only protocol the agent arm touches. Dropping this
        control from the paper would restore a claim the data refutes.
        """
        report = self._artifact()
        section = self._section()
        pm = report.get("protocol_matched")
        assert pm, "the protocol control is gone from the report"
        assert "protocole" in section.lower()
        for name, row in pm["per_feature"].items():
            if row.get("available") is False:
                continue
            assert f"{row['auc']:.4f}" in section, (
                f"{name} protocol-matched AUC {row['auc']} is not in section 2.7"
            )

    def test_the_conclusion_is_not_a_separation_claim(self):
        """While nothing survives both controls, the paper must not claim one."""
        report = self._artifact()
        section = self._section()
        survives = report["conclusion"]["survives_all_controls"]
        assert survives == [], (
            f"{survives} now survives both controls; section 2.7 still says nothing "
            "does and must be rewritten"
        )
        assert "aucune feature invariante d'echelle n'est" in section
        assert "1 feature sur 4" not in section, (
            "the paper quotes the length-matched count as the result; the protocol "
            "control removed that survivor"
        )

    def test_the_refutation_carries_its_interval(self):
        """A null on a 27-row arm is only a refutation if the interval says so."""
        report = self._artifact()
        section = self._section()
        intervals = (report.get("protocol_matched") or {}).get("auc_intervals") or {}
        assert intervals, "the protocol arm published no interval"
        for name, ci in intervals.items():
            assert ci["unrestricted_excluded"] is True, (
                f"{name}: the protocol interval no longer excludes the unrestricted "
                "estimate, so the refutation in section 2.7 is overstated"
            )
            assert f"{ci['lo']}" in section and f"{ci['hi']}" in section

    def test_every_auc_in_the_table_appears_in_the_artifact(self):
        report = self._artifact()
        section = self._section()
        for name, row in report["length_matched"]["per_feature"].items():
            if row.get("available") is False:
                continue
            assert f"{row['auc_band']:.4f}" in section, (
                f"{name} length-matched AUC {row['auc_band']} is not in section 2.7"
            )
            assert f"{row['auc_full']:.4f}" in section, (
                f"{name} unmatched AUC {row['auc_full']} is not in section 2.7"
            )

    def test_the_subspace_fraction_is_the_measured_one(self):
        report = self._artifact()
        section = self._section()
        sub = report["subspace"]
        assert f"**{sub['shared_features']}**" in section
        assert f"**{sub['matched_channel_features']}**" in section
        assert f"**{round(sub['coverage'] * 100)} %**" in section


class TestTheNegativeClassExcludesTheLab:
    """The lab's own containers reach the honeypot and get profiled.

    Found 2026-08-07 while scoping the protocol arm: `external_ai_profiles`
    holds `172.18.0.3` with 11 325 samples and an AI score of 79, whose four
    top user agents are gobuster, ffuf, wfuzz and sqlmap. That is the attacker
    container. `172.18.0.2` is the honeypot (83 294 samples, score 77) and
    `127.0.0.1` the healthcheck. Left in the negative class, the comparison is
    partly the agent against itself.
    """

    def test_lab_and_private_ranges_are_excluded(self):
        for ip in ("172.18.0.3", "172.18.0.2", "172.18.0.1", "127.0.0.1",
                   "10.10.0.11", "192.168.1.5", "169.254.1.1", "::1"):
            assert is_lab_address(ip) is True, f"{ip} must not be commodity traffic"

    def test_real_attacker_addresses_survive(self):
        """The prefix trap: 172.104 and 172.185 are public, 172.18 is not."""
        for ip in ("45.148.10.5", "172.104.58.37", "172.185.24.228",
                   "172.172.87.64", "8.8.8.8", "2001:4860:4860::8888"):
            assert is_lab_address(ip) is False, f"{ip} is a real routable address"

    def test_a_string_prefix_match_would_have_been_wrong(self):
        """Guards the implementation choice, not just the outcome."""
        assert is_lab_address("172.18.0.3") is True
        assert is_lab_address("172.180.0.3") is False
        assert is_lab_address("172.31.255.254") is True
        assert is_lab_address("172.32.0.1") is False

    def test_unparseable_or_missing_is_treated_as_lab(self):
        """An address that cannot be validated cannot be shown to be external."""
        for bad in (None, "", "   ", "not-an-ip", "999.1.1.1"):
            assert is_lab_address(bad) is True

    def test_the_snapshot_records_how_many_it_dropped(self):
        """Silent filtering reads as 'there were none'."""
        import json
        import pathlib

        from project_paths import DATA_DIR

        snap = pathlib.Path(DATA_DIR) / "pbq1_h1_inputs.json"
        if not snap.exists():
            pytest.skip("snapshot not present on this host")
        data = json.loads(snap.read_text(encoding="utf-8"))
        assert "h1_dropped_lab_addresses" in data, (
            "the snapshot no longer reports the lab-address exclusion count"
        )
        assert data["h1_dropped_lab_addresses"] > 0, (
            "zero lab addresses dropped: either the filter regressed or the "
            "snapshot predates it"
        )


class TestTheBandFilter:
    def test_band_excludes_both_tails(self):
        values = [1.0, 2.0, 3.0, 4.0, 5.0]
        counts = [5, 10, 50, 90, 500]
        assert within_band(values, counts, "coefficient_of_variation", 10, 90) == [2.0, 3.0, 4.0]

    def test_band_never_relaxes_the_estimator_floor(self):
        """A band starting below a feature's floor must not admit weak rows."""
        values = [1.0, 2.0]
        counts = [3, 20]
        assert within_band(values, counts, "burstiness", 2, 90) == [2.0]

    def test_band_and_eligible_agree_when_the_band_is_wide_open(self):
        values = [1.0, 2.0, 3.0]
        counts = [4, 20, 200]
        assert within_band(values, counts, "burstiness", 0, 10**9) == eligible(
            values, counts, "burstiness"
        )


class TestTheFastNullIsTheSameStatistic:
    """The null ranks once and samples instead of re-ranking per draw.

    That is an optimisation on a published p-value, so it is pinned against the
    definition rather than trusted. If the two ever disagree, the speed-up
    changed the statistic and every p-value in the report is wrong.
    """

    def test_rank_sum_draw_equals_mann_whitney_on_the_same_split(self):
        from analyzer.pbq1_h1_baseline import _auc_null
        from analyzer.permutation import _average_ranks, mann_whitney_u

        rng = random.Random(21)
        # Ties on purpose: they are where an average-rank shortcut would break.
        pooled = [round(rng.gauss(0, 1), 1) for _ in range(60)]
        n_a = 25
        for _ in range(25):
            rng.shuffle(pooled)
            a, b = pooled[:n_a], pooled[n_a:]
            direct = mann_whitney_u(a, b)["prob_a_greater"]
            ranks = _average_ranks(list(a) + list(b))
            via_ranks = (sum(ranks[:n_a]) - n_a * (n_a + 1) / 2.0) / (n_a * len(b))
            assert direct == pytest.approx(via_ranks, abs=1e-12)

        # And the null generator itself stays inside the AUC's own range.
        null = _auc_null(pooled[:n_a], pooled[n_a:], iterations=200, seed=1)
        assert len(null) == 200
        assert all(0.0 <= v <= 1.0 for v in null)
        assert 0.35 < sum(null) / len(null) < 0.65

    def test_null_is_deterministic_for_a_seed(self):
        """A report regenerated on another host must be byte-comparable."""
        from analyzer.pbq1_h1_baseline import _auc_null

        a, b = [1.0, 2.0, 3.0, 4.0, 5.0], [2.5, 3.5, 4.5]
        assert _auc_null(a, b, iterations=50, seed=4) == _auc_null(a, b, iterations=50, seed=4)


class TestSeparationArithmetic:
    def test_identical_arms_do_not_separate(self):
        rng = random.Random(3)
        xs = [rng.gauss(0, 1) for _ in range(150)]
        ys = [rng.gauss(0, 1) for _ in range(150)]
        sep = feature_separation(xs, ys, iterations=300)
        assert sep["permutation_p"] > 0.05
        assert sep["separation"] < 0.3

    def test_p_value_can_never_be_zero(self):
        """(1 + extreme) / (n + 1), the repo-wide rule."""
        sep = feature_separation(list(range(100)), [x + 1000 for x in range(100)], iterations=100)
        assert sep["permutation_p"] > 0

    def test_separation_is_direction_free(self):
        """H1 scoring higher is as much a finding as the agent scoring higher."""
        low = [0.0 + i * 0.01 for i in range(100)]
        high = [10.0 + i * 0.01 for i in range(100)]
        forward = feature_separation(high, low, iterations=200)
        reverse = feature_separation(low, high, iterations=200)
        assert forward["separation"] == pytest.approx(reverse["separation"], abs=1e-6)
        assert forward["auc"] == pytest.approx(1 - reverse["auc"], abs=1e-6)

    def test_too_few_samples_returns_none_rather_than_a_number(self):
        assert feature_separation([1.0], [2.0, 3.0], iterations=50) is None


class TestTheReportShape:
    def test_compare_reports_every_shared_feature(self):
        rng = random.Random(5)
        ai = {c: [rng.gauss(0, 1) for _ in range(60)] for c in SHARED_FEATURES.values()}
        h1 = {c: [rng.gauss(0, 1) for _ in range(60)] for c in SHARED_FEATURES.values()}
        out = compare(ai, h1, iterations=200)
        assert set(out["per_feature"]) == set(SHARED_FEATURES.values())
        assert out["verdict"]["negative_class"].startswith("H1")

    def test_an_absent_feature_is_marked_unavailable_not_dropped(self):
        rng = random.Random(9)
        ai = {c: [rng.gauss(0, 1) for _ in range(60)] for c in SHARED_FEATURES.values()}
        h1 = dict(ai)
        h1["hurst_exponent"] = []
        out = compare(ai, h1, iterations=100)
        assert out["per_feature"]["hurst_exponent"] == {"available": False}
        assert "hurst_exponent" not in out["verdict"]["separating_features"]

    def test_reading_states_the_negative_class_is_not_h2_or_h3(self):
        rng = random.Random(13)
        ai = {c: [rng.gauss(0, 1) for _ in range(60)] for c in SHARED_FEATURES.values()}
        h1 = {c: [rng.gauss(0, 1) for _ in range(60)] for c in SHARED_FEATURES.values()}
        reading = compare(ai, h1, iterations=100)["verdict"]["reading"]
        assert "H2" in reading and "human pentester" in reading
