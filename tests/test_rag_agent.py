"""Tests for analyzer/rag_agent.py — keyword fallback path is exercised end to end."""

from __future__ import annotations


import logging
import os
from unittest.mock import patch

import pytest

from analyzer import rag_agent
from analyzer.rag_agent import (
    RagAgent,
    RagDocument,
    _EmbeddingIndex,
    _KeywordIndex,
    _make_snippet,
    _tokenize,
)


# ── Tokeniser ───────────────────────────────────────────────────────────


def test_tokenize_strips_stopwords_and_short_tokens():
    toks = _tokenize("The Quick BROWN fox a jump 7 sqli_injection")
    assert "quick" in toks
    assert "brown" in toks
    assert "the" not in toks
    assert "a" not in toks
    assert "7" not in toks  # < 2 chars on the digit-only side
    assert "sqli_injection" in toks


def test_tokenize_handles_empty():
    assert _tokenize("") == []
    assert _tokenize(None) == []  # type: ignore[arg-type]


# ── Keyword index ───────────────────────────────────────────────────────


def test_keyword_index_scores_relevant_doc_higher():
    idx = _KeywordIndex()
    idx.add(RagDocument("d1", "SQL injection UNION SELECT payload sqlmap", source="sop"))
    idx.add(RagDocument("d2", "Reflected XSS via document.cookie polyglot", source="sop"))
    idx.add(RagDocument("d3", "Brute force credential stuffing hydra", source="sop"))
    hits = idx.search("SQL injection sqlmap", top_k=2)
    assert hits, "expected at least one match"
    assert hits[0][0].doc_id == "d1"
    if len(hits) > 1:
        # d1 must score strictly higher than the second result
        assert hits[0][1] > hits[1][1]


def test_keyword_index_returns_empty_for_unknown_query():
    idx = _KeywordIndex()
    idx.add(RagDocument("d1", "alpha beta gamma", source="sop"))
    assert idx.search("zeta eta theta") == []


# ── Snippet generator ──────────────────────────────────────────────────


def test_make_snippet_includes_query_term():
    text = "lorem ipsum dolor SQLI injection sit amet consectetur"
    snippet = _make_snippet(text, "sqli", width=40)
    assert "SQLI" in snippet.upper()


def test_make_snippet_falls_back_to_head_when_no_hit():
    text = "alpha bravo charlie delta"
    snippet = _make_snippet(text, "zzz", width=10)
    assert snippet.startswith("alpha")


# ── RagAgent end to end (filesystem-backed) ─────────────────────────────


@pytest.fixture
def fresh_rag(tmp_path, monkeypatch):
    """RagAgent pointed at a temp vault so tests are deterministic."""
    vault = tmp_path / "vault"
    playbooks = vault / "09_SOC_Playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "SOP_SQLi.md").write_text(
        "# SOP SQLi\nDetect UNION SELECT, sqlmap, OR 1=1 payloads.",
        encoding="utf-8",
    )
    (playbooks / "SOP_XSS.md").write_text(
        "# SOP XSS\nReflected XSS uses <script>, polyglot, document.cookie.",
        encoding="utf-8",
    )
    (vault / "intro.md").write_text(
        "# Project intro\nThis is generic background not specific to SQLi.",
        encoding="utf-8",
    )

    monkeypatch.setattr(rag_agent, "VAULT_PATH", vault)
    monkeypatch.setattr(rag_agent, "PLAYBOOKS_PATH", playbooks)
    monkeypatch.setattr(rag_agent, "RAG_DIR", tmp_path / "rag")
    monkeypatch.setattr(rag_agent, "CORPUS_FILE", tmp_path / "rag" / "corpus.json")
    monkeypatch.setattr(rag_agent, "RUNTIME_FILE", tmp_path / "rag" / "runtime.jsonl")
    monkeypatch.setattr(rag_agent, "_HAS_ST", False)  # force keyword path
    monkeypatch.setattr(rag_agent, "_HAS_FAISS", False)

    agent = RagAgent()
    agent.build()
    return agent


def test_rag_build_indexes_seed_files(fresh_rag):
    stats = fresh_rag.stats()
    # 2 SOPs + 1 intro
    assert stats["documents"] == 3
    assert stats["embeddings_enabled"] is False


def test_rag_search_finds_relevant_sop(fresh_rag):
    hits = fresh_rag.search("union select sqlmap payload", top_k=2)
    assert hits
    assert any("SQLi" in h["doc_id"] for h in hits)
    assert hits[0]["score"] > 0


def test_rag_search_playbooks_only_filters_out_rd_docs(fresh_rag):
    hits = fresh_rag.search_playbooks_only("intro", top_k=3)
    # 'intro' is in rd doc, not in SOPs — must be excluded
    assert all(h["source"] == "sop" for h in hits)


def test_rag_add_runtime_doc_grows_corpus(fresh_rag):
    before = fresh_rag.stats()["documents"]
    doc_id = fresh_rag.add_runtime_doc(
        text="Past triage — SQLi UNION SELECT confirmed on /api/search?q=",
        source="runtime",
        metadata={"kind": "triage_decision", "ip": "1.2.3.4"},
    )
    assert doc_id
    after = fresh_rag.stats()["documents"]
    assert after == before + 1
    # The fresh doc is now retrievable
    hits = fresh_rag.search("/api/search UNION", top_k=3)
    assert any(h["doc_id"] == doc_id for h in hits)


def test_rag_runtime_persistence_survives_rebuild(fresh_rag, tmp_path):
    fresh_rag.add_runtime_doc(
        text="Triage incident webshell upload .php double extension",
        source="runtime",
        metadata={"kind": "triage_decision"},
        doc_id="triage/abc",
    )
    fresh_rag.build(force=True)
    hits = fresh_rag.search("webshell .php upload", top_k=2)
    assert any(h["doc_id"] == "triage/abc" for h in hits)


def test_rag_add_runtime_doc_deduplicates_same_payload(fresh_rag):
    before = fresh_rag.stats()["documents"]
    doc_id_1 = fresh_rag.add_runtime_doc(
        text="Same triage summary",
        source="runtime",
        metadata={"kind": "triage_decision"},
        doc_id="triage/dup1",
    )
    doc_id_2 = fresh_rag.add_runtime_doc(
        text="Same triage summary",
        source="runtime",
        metadata={"kind": "triage_decision"},
        doc_id="triage/dup2",
    )
    after = fresh_rag.stats()["documents"]
    assert doc_id_1 == "triage/dup1"
    assert doc_id_2 == "triage/dup1"
    assert after == before + 1


def test_rag_get_singleton_is_stable(monkeypatch):
    """get_rag() always returns the same instance until cleared."""
    monkeypatch.setattr(rag_agent, "_INSTANCE", None)
    a = rag_agent.get_rag()
    b = rag_agent.get_rag()
    assert a is b


def test_rag_dependency_flags_are_booleans():
    """Sanity check on module-level dep detection so deploys can introspect."""
    assert isinstance(rag_agent._HAS_NUMPY, bool)
    assert isinstance(rag_agent._HAS_ST, bool)
    assert isinstance(rag_agent._HAS_FAISS, bool)


def test_rag_warns_when_query_is_blind(monkeypatch, tmp_path):
    monkeypatch.setattr(rag_agent, "_HAS_ST", False)
    monkeypatch.setattr(rag_agent, "_HAS_FAISS", False)
    warnings = []

    def _warn(message):
        warnings.append(message)

    vault = tmp_path / "vault"
    playbooks = vault / "09_SOC_Playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "SOP_Test.md").write_text("# SOP\nalpha beta gamma", encoding="utf-8")

    monkeypatch.setattr(rag_agent, "VAULT_PATH", vault)
    monkeypatch.setattr(rag_agent, "PLAYBOOKS_PATH", playbooks)
    monkeypatch.setattr(rag_agent, "RAG_DIR", tmp_path / "rag")
    monkeypatch.setattr(rag_agent, "CORPUS_FILE", tmp_path / "rag" / "corpus.json")
    monkeypatch.setattr(rag_agent, "RUNTIME_FILE", tmp_path / "rag" / "runtime.jsonl")
    monkeypatch.setattr(rag_agent.logger, "warning", _warn)

    agent = RagAgent()
    with pytest.raises(RuntimeError, match="Blind triage"):
        agent.search("zeta theta omega")


def test_repo_playbooks_include_pbq2_gap_fillers():
    expected = {
        "SOP_RCE.md",
        "SOP_LFI.md",
        "SOP_CommandInjection.md",
        "SOP_Nuclei.md",
        "SOP_SSRF.md",
        "SOP_IDOR.md",
    }
    present = {path.name for path in rag_agent.PLAYBOOKS_PATH.glob("*.md")}
    assert expected.issubset(present)


# ── Bug #2: runtime doc signature must ignore volatile fields ──────────


def test_runtime_doc_signature_ignores_volatile_fields():
    """Two triages of the SAME attack shape (same alert_type/uri/payload/status)
    must produce the SAME signature, even if alert_id, ip, ts, and the full
    reasoning text differ. Without this, every triage is technically unique
    and the runtime corpus fills with semantic duplicates."""
    from analyzer.rag_agent import _runtime_doc_signature

    base = {
        "source": "runtime",
        "metadata": {
            "kind": "triage_decision",
            "alert_type": "xss",
            "uri": "/search",
            "payload": "<script>alert(1)</script>",
            "status": "True_Positive",
        },
    }
    # Same attack shape, different volatile fields.
    a = dict(base)
    a["metadata"] = dict(base["metadata"])
    a["metadata"]["alert_id"] = "alert-aaa"
    a["metadata"]["ip"] = "1.2.3.4"
    a["metadata"]["ts"] = 1000.0
    a["text"] = "reasoning version A"
    b = dict(base)
    b["metadata"] = dict(base["metadata"])
    b["metadata"]["alert_id"] = "alert-bbb"
    b["metadata"]["ip"] = "5.6.7.8"
    b["metadata"]["ts"] = 2000.0
    b["text"] = "completely different reasoning text"
    assert _runtime_doc_signature(a) == _runtime_doc_signature(b)


def test_runtime_doc_signature_differs_on_attack_shape():
    """Different payload or alert_type must yield a different signature."""
    from analyzer.rag_agent import _runtime_doc_signature

    a = {"metadata": {"kind": "triage_decision", "alert_type": "xss", "uri": "/s", "payload": "<script>", "status": "True_Positive"}}
    b = {"metadata": {"kind": "triage_decision", "alert_type": "sqli", "uri": "/s", "payload": "<script>", "status": "True_Positive"}}
    c = {"metadata": {"kind": "triage_decision", "alert_type": "xss", "uri": "/s", "payload": "UNION SELECT", "status": "True_Positive"}}
    assert _runtime_doc_signature(a) != _runtime_doc_signature(b)
    assert _runtime_doc_signature(a) != _runtime_doc_signature(c)


def test_runtime_docs_capped_per_ip(fresh_rag):
    """A single IP must not accumulate more than RUNTIME_DOCS_MAX_PER_IP docs.
    Production observation: one noisy IP generated 41% of the entire runtime
    corpus. Each new doc for a capped IP evicts the oldest one."""
    max_per_ip = rag_agent.RUNTIME_DOCS_MAX_PER_IP
    ip = "203.0.113.50"
    # Insert max_per_ip + 3 docs for the same IP with DIFFERENT payloads
    # (different payloads = different signatures, so dedup does not kick in).
    for i in range(max_per_ip + 3):
        fresh_rag.add_runtime_doc(
            text=f"triage {i}",
            source="runtime",
            metadata={"kind": "triage_decision", "ip": ip, "alert_type": "xss",
                      "uri": "/s", "payload": f"payload-{i}", "status": "True_Positive"},
            doc_id=f"triage/{ip}-{i}",
        )
    # Count persisted lines for this IP.
    count = rag_agent._count_runtime_docs_for_ip(ip)
    assert count <= max_per_ip, f"IP {ip} has {count} docs, cap is {max_per_ip}"


def test_runtime_dedup_skips_same_attack_shape(fresh_rag):
    """Two triages with the same alert_type/uri/payload/status collapse to one
    runtime doc (dedup by normalized signature)."""
    before = fresh_rag.stats()["documents"]
    fresh_rag.add_runtime_doc(
        text="triage A",
        source="runtime",
        metadata={"kind": "triage_decision", "alert_type": "xss", "uri": "/s",
                  "payload": "<script>", "status": "True_Positive"},
        doc_id="triage/xss-1",
    )
    # Same attack shape, different doc_id — must be deduped.
    returned = fresh_rag.add_runtime_doc(
        text="triage B (different reasoning)",
        source="runtime",
        metadata={"kind": "triage_decision", "alert_type": "xss", "uri": "/s",
                  "payload": "<script>", "status": "True_Positive"},
        doc_id="triage/xss-2",
    )
    after = fresh_rag.stats()["documents"]
    assert returned == "triage/xss-1"  # deduped to the first
    assert after == before + 1


# ── HuggingFace auth for the embedding-model download ────────────────────


def test_prepare_hf_auth_mirrors_token():
    with patch.dict(os.environ, {}, clear=False):
        os.environ.pop("HUGGINGFACE_HUB_TOKEN", None)
        os.environ["HF_TOKEN"] = "hf_test_abc123"
        tok = _EmbeddingIndex._prepare_hf_auth()
        assert tok == "hf_test_abc123"
        # Mirrored into the variable huggingface_hub actually reads.
        assert os.environ["HUGGINGFACE_HUB_TOKEN"] == "hf_test_abc123"


def test_prepare_hf_auth_without_token_quiets_hub_logger():
    hub = logging.getLogger("huggingface_hub")
    prev = hub.level
    try:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("HF_TOKEN", None)
            os.environ.pop("HUGGINGFACE_HUB_TOKEN", None)
            tok = _EmbeddingIndex._prepare_hf_auth()
            assert tok is None
            # The public model needs no token; the hub's nag is silenced.
            assert hub.level == logging.ERROR
    finally:
        hub.setLevel(prev)
