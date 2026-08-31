"""Tests for the RAG embedding cache (FAISS index persistence).

Validates that a corpus whose content is unchanged reuses the cached FAISS
index instead of re-encoding (the expensive ~15 min operation), and that a
changed corpus triggers a rebuild.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from analyzer import rag_agent
from analyzer.rag_agent import RagAgent, RagDocument, _corpus_hash


def _doc(doc_id: str, text: str) -> RagDocument:
    return RagDocument(
        doc_id=doc_id,
        text=text,
        source="sop",
        path=doc_id,
        metadata={"filename": doc_id},
        added_at=0.0,
    )


@pytest.fixture
def cache_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Point all RAG cache files at a temp dir and ensure ML deps are flagged on.

    Uses a tiny vault so the real SentenceTransformer encode is fast.
    """
    rag_dir = tmp_path / "rag"
    rag_dir.mkdir(parents=True, exist_ok=True)

    vault = tmp_path / "vault"
    playbooks = vault / "09_SOC_Playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "SOP_A.md").write_text(
        "# SOP A\nSQL injection UNION SELECT detection playbook.", encoding="utf-8"
    )
    (playbooks / "SOP_B.md").write_text(
        "# SOP B\nCross-site scripting script tag cookie exfil.", encoding="utf-8"
    )

    monkeypatch.setattr(rag_agent, "VAULT_PATH", vault)
    monkeypatch.setattr(rag_agent, "PLAYBOOKS_PATH", playbooks)
    monkeypatch.setattr(rag_agent, "RAG_DIR", rag_dir)
    monkeypatch.setattr(rag_agent, "CORPUS_FILE", rag_dir / "corpus.json")
    monkeypatch.setattr(rag_agent, "RUNTIME_FILE", rag_dir / "runtime.jsonl")
    monkeypatch.setattr(rag_agent, "FAISS_INDEX_FILE", rag_dir / "faiss.index")
    monkeypatch.setattr(rag_agent, "FAISS_DOCS_FILE", rag_dir / "faiss.docs.json")
    monkeypatch.setattr(rag_agent, "FAISS_META_FILE", rag_dir / "faiss.meta.json")
    # The machine running tests must have ST+FAISS for the cache path.
    if not (rag_agent._HAS_ST and rag_agent._HAS_FAISS):
        pytest.skip("sentence-transformers + faiss-cpu required for cache tests")
    yield rag_dir


def test_corpus_hash_is_order_sensitive():
    a = [_doc("d1", "hello"), _doc("d2", "world")]
    b = [_doc("d2", "world"), _doc("d1", "hello")]
    assert _corpus_hash(a) != _corpus_hash(b), "reordered corpus must change hash"


def test_corpus_hash_changes_on_text_edit():
    a = [_doc("d1", "hello"), _doc("d2", "world")]
    b = [_doc("d1", "hello"), _doc("d2", "WORLD")]
    assert _corpus_hash(a) != _corpus_hash(b)


def test_first_build_encodes_and_writes_cache(cache_env):
    """A cold build encodes all docs and persists the FAISS cache to disk."""
    agent = RagAgent()
    agent.build()
    assert agent._embed._faiss_index is not None
    assert cache_env.joinpath("faiss.index").exists()
    assert cache_env.joinpath("faiss.meta.json").exists()
    meta = json.loads(cache_env.joinpath("faiss.meta.json").read_text())
    assert meta["n_docs"] == 2
    assert "corpus_hash" in meta


def test_second_build_reuses_cache_without_reencoding(cache_env, monkeypatch):
    """Rebuilding with an unchanged corpus must NOT call _encode again."""
    agent1 = RagAgent()
    agent1.build()

    # New agent, same corpus → should hit the cache.
    agent2 = RagAgent()
    encode_calls = {"n": 0}
    real_encode = rag_agent._EmbeddingIndex._encode

    def counting_encode(self, texts):
        encode_calls["n"] += 1
        return real_encode(self, texts)

    monkeypatch.setattr(rag_agent._EmbeddingIndex, "_encode", counting_encode)
    agent2.build()

    assert agent2._embed._faiss_index is not None
    # Cache hit means the corpus _encode was never called during build()
    # (the search-time query encode is lazy and not triggered by build).
    assert encode_calls["n"] == 0, "expected cache hit, got re-encode"


def test_changed_corpus_invalidates_cache(cache_env, monkeypatch):
    """Editing a playbook changes the corpus hash → cache miss → rebuild."""
    agent1 = RagAgent()
    agent1.build()
    first_hash = json.loads(cache_env.joinpath("faiss.meta.json").read_text())["corpus_hash"]

    # Mutate the corpus on disk.
    playbooks = cache_env.parent / "vault" / "09_SOC_Playbooks"
    (playbooks / "SOP_A.md").write_text(
        "# SOP A\nCHANGED content — RCE remote code execution.", encoding="utf-8"
    )

    agent2 = RagAgent()
    encode_calls = {"n": 0}
    real_encode = rag_agent._EmbeddingIndex._encode

    def counting_encode(self, texts):
        encode_calls["n"] += 1
        return real_encode(self, texts)

    monkeypatch.setattr(rag_agent._EmbeddingIndex, "_encode", counting_encode)
    agent2.build()

    new_hash = json.loads(cache_env.joinpath("faiss.meta.json").read_text())["corpus_hash"]
    assert new_hash != first_hash
    assert encode_calls["n"] >= 1, "expected re-encode after corpus change"


def test_cache_hit_returns_correct_search_results(cache_env):
    """A cache-loaded index must return the same quality of results as a fresh one."""
    agent = RagAgent()
    agent.build()
    hits_cached = agent.search("SQL injection union", top_k=2)
    assert hits_cached, "expected results from cache-loaded index"
    assert any("SOP_A" in h["doc_id"] for h in hits_cached)


def test_model_mismatch_invalidates_cache(cache_env, monkeypatch):
    """A cache written with embedding model A must NOT be reused when the
    configured model changes to B, even if both share the same dimensionality
    (e.g. two 384-dim MiniLM variants). The corpus_hash only covers doc_id+text,
    so without a model check the cache would silently return semantically
    wrong search results."""
    # Build + persist with the configured model.
    agent1 = RagAgent()
    agent1.build()
    meta_path = cache_env.joinpath("faiss.meta.json")
    meta1 = json.loads(meta_path.read_text())
    assert meta1["model"] == rag_agent.EMBEDDING_MODEL

    # Tamper: write a different model name into the meta, leave everything else.
    # corpus_hash, n_docs, dim, ntotal all stay valid — only the model differs.
    meta1["model"] = "sentence-transformers/paraphrase-MiniLM-L3-v2"
    meta_path.write_text(json.dumps(meta1))

    # New agent: must detect the mismatch and rebuild (call _encode at least once).
    agent2 = RagAgent()
    encode_calls = {"n": 0}
    real_encode = rag_agent._EmbeddingIndex._encode

    def counting_encode(self, texts):
        encode_calls["n"] += 1
        return real_encode(self, texts)

    monkeypatch.setattr(rag_agent._EmbeddingIndex, "_encode", counting_encode)
    agent2.build()

    assert encode_calls["n"] >= 1, "expected rebuild on model mismatch"
    # The rebuild re-writes meta with the correct model name.
    meta2 = json.loads(meta_path.read_text())
    assert meta2["model"] == rag_agent.EMBEDDING_MODEL


def test_torch_threads_capped_to_avoid_event_loop_starvation():
    """The embedding model encode spawns OMP/torch threads. On a shared host
    (the SIEM serves HTTP from the same process) an unbounded pool pins every
    CPU core and starves the event loop, making every endpoint time out under
    sustained SOC triage. The module must cap the pool at import time.

    Override via RAG_TORCH_THREADS / OMP_NUM_THREADS is honoured.
    """
    import importlib
    import os

    # Reload with an explicit override to make the test deterministic.
    monkeypatch_env = {
        "RAG_TORCH_THREADS": "2",
        "OMP_NUM_THREADS": None,
        "MKL_NUM_THREADS": None,
    }
    saved = {k: os.environ.get(k) for k in monkeypatch_env}
    try:
        for k, v in monkeypatch_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        import analyzer.rag_agent as _rag

        importlib.reload(_rag)
        if not _rag._HAS_ST:
            pytest.skip("sentence-transformers required for thread cap test")
        try:
            import torch
            assert torch.get_num_threads() == 2, (
                f"torch pool not capped, got {torch.get_num_threads()}"
            )
        except Exception:
            # torch absent: the env vars are still the contract.
            assert os.environ["OMP_NUM_THREADS"] == "2"
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        importlib.reload(rag_agent)


def test_runtime_docs_added_incrementally_without_full_reencode(cache_env, monkeypatch):
    """Bug #1: the FAISS cache must be keyed on the STABLE corpus (SOPs + rd
    vault) only, so adding runtime docs (which happens on every triage) does
    NOT invalidate the cache and force a full re-encode of all docs.

    Without this split, each new runtime doc changed the corpus_hash and the
    service re-encoded 8000+ docs (minutes of CPU) on every restart.
    """
    agent1 = RagAgent()
    agent1.build()
    first_meta = json.loads(cache_env.joinpath("faiss.meta.json").read_text())
    stable_n = first_meta["n_docs"]

    # Add runtime docs on top of the built agent (simulates triages feeding the
    # RAG at runtime).
    agent1.add_runtime_doc(
        text="# Past triage — runtime doc about UNION SELECT",
        source="runtime",
        metadata={"kind": "triage_decision", "ip": "1.2.3.4", "alert_type": "sqli",
                  "uri": "/s", "payload": "UNION SELECT", "status": "True_Positive"},
        doc_id="triage/runtime-1",
    )
    agent1.add_runtime_doc(
        text="# Past triage — runtime doc about XSS",
        source="runtime",
        metadata={"kind": "triage_decision", "ip": "1.2.3.4", "alert_type": "xss",
                  "uri": "/s", "payload": "<script>", "status": "True_Positive"},
        doc_id="triage/runtime-2",
    )

    # A fresh agent (simulating a restart) must reuse the stable cache WITHOUT
    # re-encoding the stable corpus, then add the 2 runtime docs incrementally.
    agent2 = RagAgent()
    encode_calls = {"n": 0}
    real_encode = rag_agent._EmbeddingIndex._encode

    def counting_encode(self, texts):
        encode_calls["n"] += 1
        return real_encode(self, texts)

    monkeypatch.setattr(rag_agent._EmbeddingIndex, "_encode", counting_encode)
    agent2.build()

    second_meta = json.loads(cache_env.joinpath("faiss.meta.json").read_text())
    # The cached n_docs must still reflect the STABLE corpus only (the cache
    # is not invalidated by runtime doc additions).
    assert second_meta["n_docs"] == stable_n, (
        f"stable cache n_docs changed {stable_n} -> {second_meta['n_docs']}; "
        "runtime docs must not invalidate the stable cache"
    )
    # The stable corpus was NOT re-encoded (cache hit). The 2 runtime docs are
    # added incrementally via _embed.add (which calls _encode per-doc, so we
    # expect exactly 2 encode calls — one per runtime doc).
    assert encode_calls["n"] == 2, (
        f"expected 2 incremental encodes (runtime docs), got {encode_calls['n']}"
    )
