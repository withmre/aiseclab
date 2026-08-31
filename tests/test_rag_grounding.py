"""The SOC agent must be grounded on playbooks, not on its own past verdicts.

The project publishes "LLM + RAG triage" as a capability. Production said
otherwise: 47 of 3,593 LLM-path decisions cited a real SOP, so 98.7% of the
time the agent retrieved its own prior conclusions and called that grounding.

The mechanism was a filter in the wrong place. `search()` pulled `top_k*2` from
the whole index and dropped non-SOP sources afterwards, so once the runtime
corpus outgrew the 20 playbooks it owned the global top-k and the SOP filter
had nothing left to keep. The agent's fallback then re-ran a full-corpus search
and returned those same runtime documents.
"""
from __future__ import annotations

import json

import pytest

from analyzer import rag_agent
from analyzer.rag_agent import (
    RagAgent,
    RagDocument,
    _cap_runtime_docs,
    _find_runtime_duplicate,
    _KeywordIndex,
    _runtime_doc_signature,
)


@pytest.fixture()
def rag_env(tmp_path, monkeypatch):
    """A corpus where runtime docs vastly outnumber the playbooks, as in prod."""
    vault = tmp_path / "vault"
    playbooks = vault / "09_SOC_Playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "SOP_SQLi.md").write_text(
        "SQL injection playbook. union select payload sqlmap tautology "
        "detection and containment steps for injection attempts.",
        encoding="utf-8",
    )
    (playbooks / "SOP_XSS.md").write_text(
        "Cross site scripting playbook. script alert cookie reflected payload.",
        encoding="utf-8",
    )
    monkeypatch.setattr(rag_agent, "VAULT_PATH", vault)
    monkeypatch.setattr(rag_agent, "PLAYBOOKS_PATH", playbooks)
    monkeypatch.setattr(rag_agent, "RAG_DIR", tmp_path / "rag")
    monkeypatch.setattr(rag_agent, "CORPUS_FILE", tmp_path / "rag" / "corpus.json")
    monkeypatch.setattr(rag_agent, "RUNTIME_FILE", tmp_path / "rag" / "runtime.jsonl")
    monkeypatch.setattr(rag_agent, "_HAS_ST", False)
    monkeypatch.setattr(rag_agent, "_HAS_FAISS", False)
    return tmp_path


class TestSourceFilterIsPushedDown:
    def test_playbook_search_survives_a_flood_of_runtime_docs(self, rag_env):
        """The production shape: the agent's own summaries outnumber the SOPs.

        Every runtime doc here is worded to score highly on the same query, so
        a post-retrieval filter returns nothing at all.
        """
        agent = RagAgent()
        agent.build()
        for i in range(50):
            agent.add_runtime_doc(
                f"Triage {i}: union select payload sqlmap injection observed and cleared",
                source="runtime",
                metadata={"kind": "triage", "alert_type": "sqli", "uri": f"/p{i}",
                          "payload": f"p{i}", "status": "True_Positive"},
                persist=False,
            )

        hits = agent.search_playbooks_only("union select sqlmap injection", top_k=3)

        assert hits, "the SOP filter returned nothing while 2 playbooks matched"
        assert all(h["source"] == "sop" for h in hits)
        assert any("SQLi" in (h["path"] or "") for h in hits)

    def test_the_keyword_index_filters_before_ranking(self, rag_env):
        idx = _KeywordIndex()
        idx.add(RagDocument("sop1", "union select injection playbook", source="sop"))
        for i in range(20):
            idx.add(RagDocument(f"rt{i}", "union select injection triage", source="runtime"))

        hits = idx.search("union select injection", top_k=3, sources={"sop"})

        assert [d.doc_id for d, _ in hits] == ["sop1"]

    def test_no_filter_still_returns_everything(self, rag_env):
        idx = _KeywordIndex()
        idx.add(RagDocument("sop1", "union select injection playbook", source="sop"))
        idx.add(RagDocument("rt1", "union select injection triage", source="runtime"))

        hits = idx.search("union select injection", top_k=5)

        assert len(hits) == 2

    def test_an_empty_playbook_result_is_not_an_error(self, rag_env):
        """Legitimate outcome: no playbook covers this alert class. The caller
        falls back. Raising here would turn a coverage gap into a crash."""
        agent = RagAgent()
        agent.build()

        assert agent.search_playbooks_only("quantum entanglement dishwasher") == []

    def test_a_blind_full_corpus_query_still_raises(self, rag_env):
        """The blind-triage guard must survive the refactor: an empty result on
        the unfiltered path means the index is broken, not that the corpus has
        a gap."""
        agent = RagAgent()
        agent.build()

        with pytest.raises(RuntimeError, match="Blind triage"):
            agent.search("zzzzqqqq nonexistentterm", top_k=3)


class TestSelfGroundingCap:
    def test_at_most_one_runtime_doc_reaches_a_result(self):
        ranked = [
            (RagDocument(f"rt{i}", "t", source="runtime"), 1.0 - i * 0.01) for i in range(5)
        ]
        ranked.insert(2, (RagDocument("sop1", "t", source="sop"), 0.9))

        capped = _cap_runtime_docs(ranked, top_k=3)[:3]

        assert sum(1 for d, _ in capped if d.source == "runtime") == 1
        assert any(d.source == "sop" for d, _ in capped)

    def test_stable_docs_keep_their_relative_order(self):
        ranked = [
            (RagDocument("sop1", "t", source="sop"), 0.9),
            (RagDocument("rd1", "t", source="rd"), 0.8),
            (RagDocument("sop2", "t", source="sop"), 0.7),
        ]

        assert [d.doc_id for d, _ in _cap_runtime_docs(ranked, top_k=3)] == [
            "sop1", "rd1", "sop2"
        ]

    def test_a_runtime_only_corpus_yields_one_document_not_three(self):
        """The cap holds even when it makes the result short.

        Backfilling to top_k was the first implementation and it defeated the
        cap in the exact case that matters: an attack shape the agent has
        triaged many times, where padding returns three of its own verdicts.
        One document is a true statement about how much the corpus knows.
        """
        ranked = [
            (RagDocument(f"rt{i}", "t", source="runtime"), 1.0 - i * 0.01) for i in range(3)
        ]

        capped = _cap_runtime_docs(ranked, top_k=3)

        assert len(capped) == 1
        assert capped[0][0].doc_id == "rt0"


class TestContradictoryVerdicts:
    """A re-triage that reached a different conclusion must replace the old
    document, not sit beside it. The nuclei alert documented as FN#1 existed in
    the live index as a False_Positive and a True_Positive at the same time, so
    a verdict known to be wrong was standing evidence for the next alert."""

    def _doc(self, status: str, doc_id: str = "d1") -> RagDocument:
        return RagDocument(
            doc_id,
            f"triage says {status}",
            source="runtime",
            metadata={"kind": "triage", "alert_type": "scan", "uri": "/x",
                      "payload": "nuclei", "status": status},
        )

    def test_the_signature_ignores_the_verdict(self):
        assert _runtime_doc_signature(self._doc("True_Positive")) == _runtime_doc_signature(
            self._doc("False_Positive")
        )

    def test_a_changed_verdict_is_not_treated_as_a_duplicate(self, rag_env):
        rag_agent.RAG_DIR.mkdir(parents=True, exist_ok=True)
        stored = self._doc("False_Positive")
        rag_agent.RUNTIME_FILE.write_text(
            json.dumps({"doc_id": stored.doc_id, "text": stored.text,
                        "source": "runtime", "path": "", "metadata": stored.metadata})
            + "\n",
            encoding="utf-8",
        )

        assert _find_runtime_duplicate(self._doc("True_Positive", "d2")) is None
        assert _find_runtime_duplicate(self._doc("False_Positive", "d2")) == "d1"

    def test_the_loader_keeps_the_latest_verdict(self, rag_env):
        rag_agent.RAG_DIR.mkdir(parents=True, exist_ok=True)
        lines = []
        for doc_id, status in (("d1", "False_Positive"), ("d2", "True_Positive")):
            doc = self._doc(status, doc_id)
            lines.append(json.dumps({"doc_id": doc_id, "text": doc.text, "source": "runtime",
                                     "path": "", "metadata": doc.metadata}))
        rag_agent.RUNTIME_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")

        agent = RagAgent()
        docs = agent._load_runtime_docs()

        assert len(docs) == 1
        assert docs[0].doc_id == "d2"
        assert docs[0].metadata["status"] == "True_Positive"
