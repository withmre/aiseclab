"""Guards on the PBQ3 provider-confound detector.

PBQ3 reports a real, highly significant attribution signal. The question this
detector answers is whether that signal is the *model* or the *endpoint it was
reached through*, which is the difference between "we can tell which LLM drove
the agent" and "we can tell which API served it". Two computed signals:

* families are a strict coarsening of model ids, so if the family were the
  latent variable, collapsing to families could only help. In this corpus it
  hurts (macro-F1 0.3194 to 0.2837, accuracy 0.4219 to 0.3538).
* `deepseek-chat` and `deepseek/deepseek-chat` are one model behind two routes,
  and both are separately learnable.

The detector must not fire on a corpus where neither holds, or it turns into a
disclaimer that is printed regardless of the evidence.
"""
from __future__ import annotations

from scripts.emit_results_block import (
    _canonical_confound_reading,
    _normalise_model_id,
    _pbq3_confound_block,
    _provider_duplicate_groups,
)


class TestCanonicalConfoundReading:
    def _arm(self, macro_f1, folded=None):
        arm = {"available": True, "macro_f1": macro_f1}
        if folded is not None:
            arm["folded_provider_duplicates"] = folded
        return arm

    def test_silent_when_an_arm_is_unavailable(self):
        assert _canonical_confound_reading(None, self._arm(0.3)) == ""
        assert _canonical_confound_reading(self._arm(0.3), {"available": False}) == ""

    def test_absent_confound_when_nothing_folds(self):
        reading = _canonical_confound_reading(self._arm(0.30), self._arm(0.30, folded={}))
        assert "confound is absent" in reading

    def test_names_the_folded_pair_and_reads_the_drop(self):
        exact = self._arm(0.32)
        canon = self._arm(0.24, folded={"deepseek-chat": ["deepseek-chat", "deepseek/deepseek-chat"]})
        reading = _canonical_confound_reading(exact, canon)
        assert "`deepseek-chat`" in reading and "`deepseek/deepseek-chat`" in reading
        assert "falls" in reading  # exact 0.32 -> canonical 0.24 is a drop

    def test_stable_score_reads_as_model_signal(self):
        exact = self._arm(0.31)
        canon = self._arm(0.305, folded={"llama-3.1-8b": ["llama-3.1-8b-instant", "meta-llama/llama-3.1-8b-instruct"]})
        reading = _canonical_confound_reading(exact, canon)
        assert "barely moves" in reading and "the model" in reading


class TestNormaliseModelId:
    def test_strips_the_routing_prefix(self):
        assert _normalise_model_id("deepseek/deepseek-chat") == "deepseek-chat"
        assert _normalise_model_id("meta-llama/llama-3.1-8b-instruct") == "llama-3.1-8b-instruct"

    def test_strips_the_access_tier_suffix(self):
        assert _normalise_model_id("openai/gpt-oss-120b:free") == "gpt-oss-120b"

    def test_a_direct_id_is_unchanged(self):
        assert _normalise_model_id("deepseek-chat") == "deepseek-chat"
        assert _normalise_model_id("llama-3.3-70b-versatile") == "llama-3.3-70b-versatile"

    def test_the_real_pair_collides(self):
        # The instance actually present in the production corpus.
        assert _normalise_model_id("deepseek-chat") == _normalise_model_id(
            "deepseek/deepseek-chat"
        )


class TestProviderDuplicateGroups:
    def test_finds_one_model_behind_two_routes(self):
        exact = {
            "available": True,
            "per_family": {
                "deepseek-chat": {"f1": 0.1414, "support": 59},
                "deepseek/deepseek-chat": {"f1": 0.2619, "support": 41},
                "openai/gpt-4o-mini": {"f1": 0.4952, "support": 85},
            },
        }
        groups = _provider_duplicate_groups(exact)
        assert len(groups) == 1
        assert groups[0]["base"] == "deepseek-chat"
        assert [a["id"] for a in groups[0]["arms"]] == [
            "deepseek-chat", "deepseek/deepseek-chat",
        ]

    def test_distinct_models_are_not_grouped(self):
        exact = {
            "available": True,
            "per_family": {
                "llama-3.1-8b-instant": {"f1": 0.59, "support": 421},
                "llama-3.3-70b-versatile": {"f1": 0.58, "support": 265},
            },
        }
        assert _provider_duplicate_groups(exact) == []

    def test_unavailable_arm_yields_nothing(self):
        assert _provider_duplicate_groups({"available": False}) == []
        assert _provider_duplicate_groups(None) == []


class TestConfoundBlock:
    def _attr(self, *, fam_f1, exact_f1, fam_acc=0.35, exact_acc=0.42, per=None):
        return {
            "family": {
                "available": True, "macro_f1": fam_f1,
                "accuracy": fam_acc, "n_families": 11,
            },
            "exact_model": {
                "available": True, "macro_f1": exact_f1,
                "accuracy": exact_acc, "n_families": 16,
                "per_family": per or {},
            },
        }

    def test_fires_when_coarsening_to_families_hurts(self):
        # The real direction: exact 0.3194 beats family 0.2837.
        block = "\n".join(_pbq3_confound_block(
            self._attr(fam_f1=0.2837, exact_f1=0.3194)
        ))
        assert "endpoint" in block
        assert "could only help" in block
        assert "0.3194" in block and "0.2837" in block

    def test_silent_when_families_behave_as_the_latent_variable(self):
        # Coarsening helps and no duplicate ids: there is nothing to warn about,
        # and printing the caveat anyway would make it decoration.
        assert _pbq3_confound_block(
            self._attr(fam_f1=0.45, exact_f1=0.30)
        ) == []

    def test_lists_the_duplicate_ids_with_their_scores(self):
        block = "\n".join(_pbq3_confound_block(self._attr(
            fam_f1=0.2837, exact_f1=0.3194,
            per={
                "deepseek-chat": {"f1": 0.1414, "support": 59},
                "deepseek/deepseek-chat": {"f1": 0.2619, "support": 41},
            },
        )))
        assert "`deepseek-chat`" in block
        assert "`deepseek/deepseek-chat`" in block
        assert "provider and its serving latency" in block

    def test_fires_on_duplicates_even_when_coarsening_helps(self):
        # The two signals are independent evidence; either alone is enough.
        block = "\n".join(_pbq3_confound_block(self._attr(
            fam_f1=0.45, exact_f1=0.30,
            per={
                "deepseek-chat": {"f1": 0.14, "support": 59},
                "deepseek/deepseek-chat": {"f1": 0.26, "support": 41},
            },
        )))
        assert block
        assert "could only help" not in block, "must not claim the direction it did not observe"

    def test_never_claims_model_attribution_is_established(self):
        block = "\n".join(_pbq3_confound_block(
            self._attr(fam_f1=0.2837, exact_f1=0.3194)
        ))
        assert "not established as *model* attribution" in block

    def test_unavailable_arms_produce_nothing(self):
        assert _pbq3_confound_block({"family": {"available": False},
                                     "exact_model": {"available": False}}) == []
        assert _pbq3_confound_block(None) == []
