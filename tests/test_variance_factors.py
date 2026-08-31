"""The variance decomposition gained two confound factors, both derived from
fields already recorded: the serving route (aggregator slug vs native name) and
the period the session ran in. The derivations are the only new logic; the
analyzer's math is generic and tested in test_pbq_statistics. These guard that
the route reads the slug, the period parses the corpus stamp, and a four-factor
run keeps the model dominant over the mission."""
from __future__ import annotations

from analyzer import variance_decomposition as vd
from scripts.pbq1_variance_decomposition import _serving_route, _period


class TestTheServingRouteReadsTheModelId:
    def test_an_aggregator_slug_is_openrouter(self):
        assert _serving_route("meta-llama/llama-3.1-8b-instruct") == "openrouter"
        assert _serving_route("openai/gpt-oss-20b:free") == "openrouter"

    def test_a_bare_name_is_native(self):
        assert _serving_route("llama-3.1-8b-instant") == "native"
        assert _serving_route("gemini-2.5-flash") == "native"

    def test_the_same_model_reached_two_ways_splits(self):
        # The reviewer's case: one set of weights, two serving routes.
        assert _serving_route("llama-3.1-8b-instant") != _serving_route(
            "meta-llama/llama-3.1-8b-instruct"
        )

    def test_a_missing_model_does_not_crash(self):
        assert _serving_route(None) == "native"
        assert _serving_route("") == "native"


class TestThePeriodBucketsTheStart:
    def test_it_reads_the_iso_week_from_the_corpus_stamp(self):
        assert _period("2026-06-06 13:32:16 UTC") == "2026-W23"

    def test_month_granularity_is_available(self):
        assert _period("2026-06-06 13:32:16 UTC", "month") == "2026-06"

    def test_an_unparseable_stamp_drops_out(self):
        # An empty label is dropped by the factor filter, never a junk level.
        assert _period("not-a-date") == ""
        assert _period(None) == ""
        assert _period("") == ""


class TestAFourFactorRunKeepsTheModelDominant:
    def test_route_and_period_do_not_unseat_the_model(self):
        # A feature driven only by the model, with route, mission and period as
        # independent partitions carrying no signal. The model must still win.
        models = ["m1", "m2", "m3"]
        base = {"m1": 1.0, "m2": 5.0, "m3": 9.0}
        rows = []
        for i in range(60):
            model = models[i % 3]
            rows.append({
                "model": model,
                "prompt_variant": f"v{i % 4}",
                "serving_route": "openrouter" if i % 2 else "native",
                "period": f"2026-W{20 + (i % 5):02d}",
                # base tracks the model; the tiny term aligns with no factor.
                "metrics": {"planning_feature": base[model] + (i % 7) * 0.001},
            })
        rep = vd.decompose(
            rows,
            factor_keys=("model", "prompt_variant", "serving_route", "period"),
            iterations=50, min_per_level=3,
        )
        assert rep["available"] is True
        assert rep["dominant_factor"] == "model"
        assert set(rep["summary"]) == {
            "model", "prompt_variant", "serving_route", "period"
        }
        # The model's adjusted share clears every confound's on this feature.
        s = rep["summary"]
        assert s["model"]["mean_eta_sq_adjusted"] > s["serving_route"]["mean_eta_sq_adjusted"]
        assert s["model"]["mean_eta_sq_adjusted"] > s["period"]["mean_eta_sq_adjusted"]
