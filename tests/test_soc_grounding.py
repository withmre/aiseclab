"""`sop_refs` is the only artefact substantiating the "RAG-grounded" half of PBQ2.

On production, 186 of 7,780 decisions (2.4%) cited a real playbook. 3,468 cited
the agent's own past verdicts and 3,906 cited `.md` names that are not playbooks
at all. The single biggest offender was `SOP_Behavioral.md`, hardcoded in
`soc_agent.py` in a few-shot exemplar and in `_persistent_tag_auto_tp`, cited 536
times, and it has never existed. `SOP_Scan.md`, `SOP_Enum.md` and `SOP_Recon.md`
are model inventions built by prefixing real vault filenames.

Separately, `SOP_AI_Pentest.md` was retrieved zero times in 7,780 triages while
`ai_behavior_block` is 45% of the alert queue. Its playbook was unreachable
because the query is `alert_type + uri + payload`, which for that class is a bare
URI, and because the document is French against an English embedding model.
"""
from __future__ import annotations

import json

import pytest

from analyzer import soc_agent
from analyzer.rag_agent import PLAYBOOKS_PATH
from analyzer.soc_agent import (
    AlertContext,
    _build_rag_query,
    _known_playbooks,
    _parse_llm_response,
    _split_playbook_refs,
)


def _ctx(**kw) -> AlertContext:
    base = dict(alert_id="a1", ip="203.0.113.9", alert_type="ai_behavior_block",
                raw_log="{}", uri="/cgi-bin/luci/;stok=/locale")
    base.update(kw)
    return AlertContext(**base)


class TestCitedPlaybooksMustExist:
    def test_every_literal_md_name_in_the_source_resolves_to_a_file(self):
        """The guard that would have caught SOP_Behavioral.md on the day it was
        written. Three literals in this file pointed at files that do not
        exist, and one of them was emitted on every persistent-tag escalation."""
        import re
        from pathlib import Path

        source = Path(soc_agent.__file__).read_text(encoding="utf-8")
        cited = set(re.findall(r'"(SOP_[A-Za-z0-9_]+\.md)"', source))

        assert cited, "expected the module to cite at least one playbook"
        known = _known_playbooks()
        missing = sorted(name for name in cited if name.lower() not in known)
        assert not missing, f"cited but absent from {PLAYBOOKS_PATH}: {missing}"

    def test_an_unknown_name_is_recorded_rather_than_published(self):
        accepted, rejected = _split_playbook_refs(
            ["SOP_SQLi.md", "SOP_Behavioral.md", "triage/1234.md"]
        )

        assert accepted == ["SOP_SQLi.md"]
        assert rejected == ["SOP_Behavioral.md", "triage/1234.md"]

    def test_the_parsed_decision_separates_the_two(self):
        """Dropping the unknown ones silently would make the citation rate look
        healthy, which is the number a reviewer checks first."""
        raw = json.dumps({
            "status": "True_Positive", "severity": "High", "confidence": 0.9,
            "reasoning": "x", "sop_refs": ["SOP_Behavioral.md", "SOP_SQLi.md"],
        })

        parsed = _parse_llm_response(raw)

        assert parsed["sop_refs"] == ["SOP_SQLi.md"]
        assert parsed["sop_refs_rejected"] == ["SOP_Behavioral.md"]

    def test_nothing_is_asserted_as_verified_without_a_playbook_directory(self, monkeypatch):
        monkeypatch.setattr(soc_agent, "_known_playbooks", lambda: frozenset())

        accepted, rejected = _split_playbook_refs(["SOP_SQLi.md"])

        assert accepted == []
        assert rejected == ["SOP_SQLi.md"]


class TestTheRetrievalQueryCarriesTheEvidence:
    def test_the_behavioural_block_reaches_the_query(self):
        """`ai_behavior_block` and `persistent_tag_escalation` are 95% of the
        queue and carry a bare URI with no payload; 7,301 of 7,713 alerts have
        no user agent. The behavioural score is the evidence that distinguishes
        them, and it is what SOP_AI_Pentest.md is written about."""
        query = _build_rag_query(_ctx(), {"score": 95, "level": "BLOCK", "count": 12})

        assert "behavioral_score 95" in query
        assert "level BLOCK" in query
        assert "ai_behavior_block" in query

    def test_a_missing_behavioural_block_is_not_an_error(self):
        query = _build_rag_query(_ctx(), None)

        assert query.startswith("ai_behavior_block")
        assert "behavioral_score" not in query

    def test_the_user_agent_is_included_when_present(self):
        query = _build_rag_query(_ctx(user_agent="sqlmap/1.8.5"), None)

        assert "sqlmap/1.8.5" in query


class TestPlaybooksAreReachableEndToEnd:
    """These run the real index. Slow but they are the only assertions that
    would have caught a playbook nothing can retrieve."""

    @pytest.fixture(scope="class")
    def rag(self):
        from analyzer.rag_agent import get_rag

        return get_rag()

    def test_the_ai_pentest_playbook_answers_its_own_alert_class(self, rag):
        query = _build_rag_query(_ctx(), {"score": 95, "level": "BLOCK"})

        hits = rag.search_playbooks_only(query, top_k=3)

        names = [h["metadata"].get("filename") for h in hits]
        assert "SOP_AI_Pentest.md" in names, names

    def test_the_persistent_tag_playbook_answers_its_own_alert_class(self, rag):
        query = _build_rag_query(
            _ctx(alert_type="persistent_tag_escalation", uri="/"),
            {"score": 80, "level": "BLOCK"},
        )

        hits = rag.search_playbooks_only(query, top_k=3)

        names = [h["metadata"].get("filename") for h in hits]
        assert "SOP_persistent_tag_escalation.md" in names, names

    def test_one_playbook_cannot_fill_every_slot(self, rag):
        """Chunking multiplies each SOP into several candidates, so without a
        per-file collapse the agent sees one document where it saw three."""
        hits = rag.search_playbooks_only("sql injection union select payload", top_k=3)

        names = [h["metadata"].get("filename") for h in hits]
        assert len(names) == len(set(names)), names


class TestThePayloadCacheExpires:
    def test_a_verdict_is_replayed_inside_the_window(self, monkeypatch):
        monkeypatch.setattr(soc_agent, "_PAYLOAD_CACHE", {})
        soc_agent._cache_put("k", {"status": "True_Positive"})

        assert soc_agent._cache_get("k") == {"status": "True_Positive"}

    def test_a_verdict_is_re_derived_after_the_ttl(self, monkeypatch):
        """The cache had a size cap and no expiry, and 7,713 alerts collapse to
        170 distinct keys, so a verdict was derived once per attack shape and
        replayed forever: 96% of True_Positive verdicts never called an LLM.
        A stale verdict is one from whichever build first saw that shape."""
        monkeypatch.setattr(soc_agent, "_PAYLOAD_CACHE", {})
        monkeypatch.setattr(soc_agent, "PAYLOAD_CACHE_TTL_S", 0.0)
        soc_agent._cache_put("k", {"status": "True_Positive"})

        assert soc_agent._cache_get("k") is None

    def test_the_bookkeeping_field_never_leaks_into_the_verdict(self, monkeypatch):
        monkeypatch.setattr(soc_agent, "_PAYLOAD_CACHE", {})
        soc_agent._cache_put("k", {"status": "True_Positive"})

        assert "_cached_at" not in (soc_agent._cache_get("k") or {})
