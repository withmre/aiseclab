"""
analyzer/rag_agent.py: Local RAG knowledge base for the SOC triage agent.

Indexes Markdown docs from `docs/rd_ia/` (with a strong bias toward
`09_SOC_Playbooks/` SOPs) plus a runtime-growing corpus of past triage
summaries. Returns the top-k most relevant chunks for a free-form query.

Design constraints:
  * No mandatory heavy dep: if `sentence-transformers` + `faiss-cpu` are
    not installed, the agent silently falls back to a keyword/TF-style
    scoring so unit tests and constrained CI environments still pass.
  * Pure-Python fallback uses only stdlib (re, math, collections).
  * Auto-feed: callers can `add_runtime_doc(text, source, metadata)` to
    grow the corpus during operation (used by soc_agent to remember its
    own past decisions).
  * Singleton: `get_rag()` returns the same instance per process.

Storage:
  * `data/rag/corpus.json`: persisted documents (the seeds come from the
    file system, the runtime additions live here too so they survive a
    restart).
  * `data/rag/embeddings.npy`: optional FAISS-backed vector cache.
"""

from __future__ import annotations

import hashlib
import json
import logging
import math
import os
import re
import threading
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from loguru import logger

from project_paths import DATA_DIR, PROJECT_ROOT

# Optional ML deps

try:  # pragma: no cover - presence detection only
    import numpy  # noqa: F401 - used only to set the flag below

    _HAS_NUMPY = True
except Exception:  # pragma: no cover
    _HAS_NUMPY = False

try:  # pragma: no cover - dep presence
    from sentence_transformers import SentenceTransformer  # type: ignore

    _HAS_ST = True
except Exception:  # pragma: no cover
    _HAS_ST = False

# Cap the intra-op thread pool BEFORE the model loads. The query-time encode
# only ever embeds a single short string, so a large thread pool yields no
# latency win while pinning every CPU core. On a shared host (the SIEM serves
# HTTP on the same process) unbounded OMP/torch threads starve the event loop
# and make every endpoint time out under sustained SOC triage load.
# Override with RAG_TORCH_THREADS / OMP_NUM_THREADS / MKL_NUM_THREADS.

if _HAS_ST:
    _rag_threads = int(
        os.getenv("RAG_TORCH_THREADS")
        or os.getenv("OMP_NUM_THREADS")
        or os.getenv("MKL_NUM_THREADS")
        or "2"
    )
    for _var in ("OMP_NUM_THREADS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS",
                 "NUMEXPR_NUM_THREADS", "VECLIB_MAXIMUM_THREADS"):
        os.environ.setdefault(_var, str(_rag_threads))
    try:  # pragma: no cover - only applies when torch is installed
        import torch  # type: ignore

        torch.set_num_threads(_rag_threads)
    except Exception:  # pragma: no cover
        pass

try:  # pragma: no cover - dep presence
    import faiss  # type: ignore

    _HAS_FAISS = True
except Exception:  # pragma: no cover
    _HAS_FAISS = False


VAULT_PATH = PROJECT_ROOT / "docs" / "rd_ia"
PLAYBOOKS_PATH = VAULT_PATH / "09_SOC_Playbooks"
RAG_DIR = DATA_DIR / "rag"
CORPUS_FILE = RAG_DIR / "corpus.json"
RUNTIME_FILE = RAG_DIR / "runtime_docs.jsonl"
# Persistent embedding cache: avoid re-encoding 8000+ docs (a 10-15 min CPU
# spike) on every restart when the corpus has not changed. The FAISS index is
# saved alongside a content hash; on load the hash is compared to decide
# whether to reuse the cache or rebuild.
FAISS_INDEX_FILE = RAG_DIR / "faiss.index"
FAISS_DOCS_FILE = RAG_DIR / "faiss.docs.json"
FAISS_META_FILE = RAG_DIR / "faiss.meta.json"

EMBEDDING_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
RUNTIME_DOCS_MAX_LINES = 10_000
# Cap runtime docs per source IP so one noisy attacker cannot dominate the
# corpus (observed in production: one IP = 41% of all runtime docs). When the
# cap is reached for an IP, the oldest doc for that IP is evicted.
RUNTIME_DOCS_MAX_PER_IP = int(os.getenv("RAG_RUNTIME_MAX_PER_IP", "5"))

# Upper bound on how deep a source-filtered embedding search reads. FAISS ranks
# the whole index, so retrieving the top-k *within* a source requires reaching
# past everything ranked above it. Exact for any corpus below this size, which
# the stable docs (a few hundred) and the capped runtime docs stay well under.
_MAX_FILTERED_FETCH = 5000

# How many self-generated documents may appear in one result. The agent writes
# its own triage summaries back into the index, so without a cap a query about
# an attack the agent has seen before retrieves its own past conclusions and
# calls that grounding. One is a useful precedent; three is an echo.
_MAX_RUNTIME_IN_RESULT = 1

# Tokenization for the keyword fallback.
_WORD_RE = re.compile(r"[a-zA-Z0-9_]{2,}")
# Words that add zero discriminative power for security SOP queries.
_STOPWORDS = frozenset(
    """
    a an the of to in on at for and or with by is are was were be been
    being it this that these those as from into out up down over under
    we you they i he she him her them our your their not no yes if then
    else when while because do does did done can could should would may
    might will shall must about above below between within without via
    pour avec dans sur les des une un est sont etre etait par le la
    """.split()
)


def _tokenize(text: str) -> list[str]:
    return [w.lower() for w in _WORD_RE.findall(text or "") if w.lower() not in _STOPWORDS]


@dataclass
class RagDocument:
    """A single indexed knowledge chunk."""

    doc_id: str
    text: str
    source: str  # 'sop' | 'rd' | 'runtime'
    path: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    added_at: float = 0.0


# Keyword index (always available)


class _KeywordIndex:
    """Tiny BM25-lite scorer. Good enough when ST/FAISS are unavailable."""

    def __init__(self) -> None:
        self._docs: list[RagDocument] = []
        self._doc_tokens: list[list[str]] = []
        self._df: Counter[str] = Counter()
        self._avg_len: float = 0.0

    def add(self, doc: RagDocument) -> None:
        toks = _tokenize(doc.text)
        if not toks:
            return
        self._docs.append(doc)
        self._doc_tokens.append(toks)
        for w in set(toks):
            self._df[w] += 1
        total_len = sum(len(t) for t in self._doc_tokens)
        self._avg_len = total_len / max(1, len(self._doc_tokens))

    def search(
        self,
        query: str,
        top_k: int = 3,
        sources: set[str] | None = None,
    ) -> list[tuple[RagDocument, float]]:
        """Top-k by BM25, restricted to `sources` before ranking, not after.

        Filtering after the fact is what made playbook retrieval return empty:
        the runtime corpus outnumbers the SOPs, so it owned the global top-k
        and nothing was left once non-SOP sources were dropped.
        """
        q_toks = _tokenize(query)
        if not q_toks or not self._docs:
            return []
        n_docs = len(self._docs)
        k1, b = 1.5, 0.75
        scored: list[tuple[RagDocument, float]] = []
        for doc, toks in zip(self._docs, self._doc_tokens):
            if sources is not None and doc.source not in sources:
                continue
            tf = Counter(toks)
            score = 0.0
            dl = len(toks)
            for w in q_toks:
                if w not in tf:
                    continue
                df = self._df.get(w, 0)
                if df == 0:
                    continue
                idf = math.log(1 + (n_docs - df + 0.5) / (df + 0.5))
                num = tf[w] * (k1 + 1)
                den = tf[w] + k1 * (1 - b + b * dl / max(1.0, self._avg_len))
                score += idf * (num / den)
            if score > 0:
                scored.append((doc, score))
        scored.sort(key=lambda x: x[1], reverse=True)
        return scored[:top_k]

    def reset(self) -> None:
        self._docs.clear()
        self._doc_tokens.clear()
        self._df.clear()
        self._avg_len = 0.0

    @property
    def size(self) -> int:
        return len(self._docs)


# Embedding index (optional, on top of keyword)


def _corpus_hash(docs: list[RagDocument]) -> str:
    """Stable hash of the corpus content (doc_id + text) for cache validation.

    Order-sensitive: a reordered corpus is treated as changed (the FAISS row
    order matters for doc lookup). Uses sha256 truncated to 32 hex chars.
    """
    h = hashlib.sha256()
    for d in docs:
        h.update(d.doc_id.encode("utf-8", errors="replace"))
        h.update(b"\0")
        h.update(d.text.encode("utf-8", errors="replace"))
        h.update(b"\0")
    return h.hexdigest()[:32]


class _EmbeddingIndex:
    def __init__(self) -> None:
        self._model: Any = None
        self._faiss_index: Any = None
        self._docs: list[RagDocument] = []

    @staticmethod
    def _prepare_hf_auth() -> str | None:
        """Wire up HuggingFace auth for the embedding-model download.

        The model (all-MiniLM-L6-v2) is public, so no token is required. When
        HF_TOKEN is set we mirror it into the variable huggingface_hub reads
        (higher rate limits); when it is not, we quiet the hub's per-download
        'unauthenticated requests' warning instead of logging it each rebuild.
        Returns the token if one was found.
        """
        token = os.getenv("HF_TOKEN") or os.getenv("HUGGINGFACE_HUB_TOKEN")
        if token:
            os.environ.setdefault("HUGGINGFACE_HUB_TOKEN", token)
        else:
            logging.getLogger("huggingface_hub").setLevel(logging.ERROR)
        return token

    def _ensure_model(self) -> None:
        if self._model is None and _HAS_ST:
            logger.info(f"Loading SentenceTransformer model: {EMBEDDING_MODEL}")
            self._prepare_hf_auth()
            self._model = SentenceTransformer(EMBEDDING_MODEL)

    def _encode(self, texts: list[str]) -> Any:
        self._ensure_model()
        if self._model is None:
            return None
        emb = self._model.encode(texts, normalize_embeddings=True, convert_to_numpy=True)
        return emb.astype("float32")

    def build(self, docs: list[RagDocument]) -> bool:
        """Build the FAISS index from docs, reusing a disk cache when possible.

        Returns True if the embedding index is usable (embeddings available),
        False otherwise (deps missing or encode failed).
        """
        if not (_HAS_ST and _HAS_FAISS and _HAS_NUMPY) or not docs:
            self._docs = []
            self._faiss_index = None
            return False

        corpus_hash = _corpus_hash(docs)
        if self._try_load_cache(docs, corpus_hash):
            logger.info(
                f"RAG embedding cache hit (hash={corpus_hash[:8]}), "
                f"reused {len(docs)} cached embeddings"
            )
            return True

        embeds = self._encode([d.text for d in docs])
        if embeds is None or embeds.size == 0:
            self._docs = []
            self._faiss_index = None
            return False
        dim = embeds.shape[1]
        index = faiss.IndexFlatIP(dim)
        index.add(embeds)
        self._faiss_index = index
        self._docs = list(docs)
        self._save_cache(corpus_hash, dim)
        return True

    def _try_load_cache(self, docs: list[RagDocument], corpus_hash: str) -> bool:
        """Load a persisted FAISS index when the corpus hash matches.

        Returns True on a successful reuse, False if the cache is missing,
        stale (hash mismatch), or unreadable (falls back to re-encoding).
        """
        if not (
            FAISS_INDEX_FILE.exists()
            and FAISS_DOCS_FILE.exists()
            and FAISS_META_FILE.exists()
        ):
            return False
        try:
            meta = json.loads(FAISS_META_FILE.read_text(encoding="utf-8"))
            if meta.get("corpus_hash") != corpus_hash:
                return False
            if meta.get("n_docs") != len(docs):
                return False
            # Validate the embedding model: a different model of the same
            # dimensionality (e.g. another 384-dim MiniLM) would produce
            # semantically different vectors but the same corpus_hash, so
            # without this check the cache silently returns wrong results.
            if meta.get("model") != EMBEDDING_MODEL:
                logger.warning(
                    f"RAG cache model mismatch (cache={meta.get('model')!r}, "
                    f"current={EMBEDDING_MODEL!r}); rebuilding."
                )
                return False
            index = faiss.read_index(str(FAISS_INDEX_FILE))
            if index.d != meta.get("dim") or index.ntotal != len(docs):
                return False
            self._faiss_index = index
            self._docs = list(docs)
            return True
        except Exception as exc:
            logger.warning(f"RAG embedding cache load failed, will rebuild: {exc}")
            return False

    def _save_cache(self, corpus_hash: str, dim: int) -> None:
        """Persist the FAISS index + corpus hash so the next startup is fast."""
        if self._faiss_index is None:
            return
        try:
            RAG_DIR.mkdir(parents=True, exist_ok=True)
            faiss.write_index(self._faiss_index, str(FAISS_INDEX_FILE))
            FAISS_DOCS_FILE.write_text(
                json.dumps([d.doc_id for d in self._docs]),
                encoding="utf-8",
            )
            FAISS_META_FILE.write_text(
                json.dumps(
                    {
                        "corpus_hash": corpus_hash,
                        "n_docs": len(self._docs),
                        "dim": dim,
                        "model": EMBEDDING_MODEL,
                        "built_at": time.time(),
                    }
                ),
                encoding="utf-8",
            )
        except Exception as exc:
            logger.warning(f"RAG embedding cache save failed: {exc}")

    def search(
        self,
        query: str,
        top_k: int = 3,
        sources: set[str] | None = None,
    ) -> list[tuple[RagDocument, float]]:
        if not (_HAS_ST and _HAS_FAISS and _HAS_NUMPY) or self._faiss_index is None:
            return []
        q = self._encode([query])
        if q is None:
            return []
        if sources is None:
            k = min(top_k, len(self._docs))
        else:
            # FAISS ranks the whole index, so a post-filter can only remove
            # what it already returned. To get the top_k *within* a source the
            # search has to reach far enough down that the filtered docs are
            # still in the result, and the only exact bound is the corpus
            # itself. That is cheap here: IndexFlatIP over a few hundred to a
            # few thousand vectors is microseconds, and the runtime corpus is
            # capped elsewhere. _MAX_FILTERED_FETCH keeps it bounded if the
            # index ever grows past that assumption.
            k = min(len(self._docs), _MAX_FILTERED_FETCH)
        if k == 0:
            return []
        distances, indices = self._faiss_index.search(q, k)
        out: list[tuple[RagDocument, float]] = []
        for idx, score in zip(indices[0], distances[0]):
            if 0 <= idx < len(self._docs):
                doc = self._docs[idx]
                if sources is not None and doc.source not in sources:
                    continue
                out.append((doc, float(score)))
                if len(out) >= top_k:
                    break
        return out

    def add(self, doc: RagDocument) -> None:
        if not (_HAS_ST and _HAS_FAISS and _HAS_NUMPY):
            return
        emb = self._encode([doc.text])
        if emb is None:
            return
        if self._faiss_index is None:
            dim = emb.shape[1]
            self._faiss_index = faiss.IndexFlatIP(dim)
        self._faiss_index.add(emb)
        self._docs.append(doc)


# RagAgent


def _cap_runtime_docs(
    ranked: list[tuple[RagDocument, float]], top_k: int
) -> list[tuple[RagDocument, float]]:
    """Let at most _MAX_RUNTIME_IN_RESULT self-generated docs into a result.

    Order is otherwise preserved, so this demotes rather than reranks.

    A short result is deliberate. Backfilling the dropped runtime docs when
    fewer than top_k survive was the first implementation and it defeated the
    cap in exactly the case that matters: when the agent has seen an attack
    shape many times and the corpus offers little else, padding returns three
    of its own past verdicts and calls it grounding. Returning one document is
    a true statement about how much the corpus knows.
    """
    kept: list[tuple[RagDocument, float]] = []
    runtime_seen = 0
    for doc, score in ranked:
        if doc.source == "runtime":
            runtime_seen += 1
            if runtime_seen > _MAX_RUNTIME_IN_RESULT:
                continue
        kept.append((doc, score))
        if len(kept) >= top_k:
            break
    return kept


def _chunk_document(
    rel: str,
    text: str,
    source: str,
    path: str,
    filename: str,
    added_at: float,
) -> list[RagDocument]:
    """Split a markdown document at its top-level `##` sections.

    The embedding model is all-MiniLM-L6-v2 with `max_seq_length` 256, so 254
    content tokens survive. Every one of the 20 playbooks exceeds that:
    SOP_WebShell is 1,346 tokens and 18.9% of it was embedded, and the median
    playbook contributed roughly 24%. A document indexed whole is therefore
    matched on its opening quarter, and the decision tree, severity matrix and
    escalation rule the agent is supposed to follow sit past the cut, so a
    correct hit still could not ground the verdict.

    Sections keep their document's heading so a chunk retrieved alone still
    says which attack it belongs to. Short documents are left whole: chunking
    something that already fits adds retrieval candidates without adding reach.
    """
    if source != "sop":
        return [RagDocument(
            doc_id=rel, text=text, source=source, path=path,
            metadata={"filename": filename}, added_at=added_at,
        )]

    lines = text.splitlines()
    title = next((ln for ln in lines if ln.startswith("# ")), f"# {filename}")
    sections: list[tuple[str, list[str]]] = []
    current_name = ""
    current: list[str] = []
    for line in lines:
        if line.startswith("## "):
            if current:
                sections.append((current_name, current))
            current_name = line[3:].strip()
            current = [line]
        else:
            current.append(line)
    if current:
        sections.append((current_name, current))

    # One section, or none: nothing to split on.
    if len([s for s in sections if s[0]]) < 2:
        return [RagDocument(
            doc_id=rel, text=text, source=source, path=path,
            metadata={"filename": filename}, added_at=added_at,
        )]

    docs: list[RagDocument] = []
    for index, (name, body) in enumerate(sections):
        chunk = "\n".join(body).strip()
        if not chunk:
            continue
        # The document heading rides along so a chunk retrieved on its own
        # still identifies its playbook to the model.
        chunk_text = chunk if index == 0 else f"{title}\n\n{chunk}"
        docs.append(RagDocument(
            doc_id=f"{rel}#{index}",
            text=chunk_text,
            source=source,
            path=path,
            metadata={"filename": filename, "section": name},
            added_at=added_at,
        ))
    return docs


def _dedupe_by_filename(
    ranked: list[tuple[RagDocument, float]], top_k: int
) -> list[tuple[RagDocument, float]]:
    """One result per playbook, keeping its best-scoring section.

    Chunking multiplies each playbook into several candidates, so without this
    a single well-matched SOP takes every slot and the agent sees one document
    where it used to see three.
    """
    kept: list[tuple[RagDocument, float]] = []
    seen: set[str] = set()
    for doc, score in ranked:
        key = str((doc.metadata or {}).get("filename") or doc.doc_id)
        if key in seen:
            continue
        seen.add(key)
        kept.append((doc, score))
        if len(kept) >= top_k:
            break
    return kept


class RagAgent:
    """Hybrid RAG agent: prefers embeddings, always keeps a keyword fallback."""

    def __init__(self) -> None:
        self._keyword = _KeywordIndex()
        self._embed = _EmbeddingIndex()
        self._lock = threading.RLock()
        self._built_at: float = 0.0

    # ---- File-system seeding --------------------------------------------

    def _iter_seed_files(self) -> Iterable[Path]:
        # Bias toward playbooks: they go first so they index first too.
        if PLAYBOOKS_PATH.exists():
            yield from sorted(PLAYBOOKS_PATH.glob("*.md"))
        if VAULT_PATH.exists():
            for p in sorted(VAULT_PATH.rglob("*.md")):
                # PLAYBOOKS already yielded
                if PLAYBOOKS_PATH in p.parents:
                    continue
                yield p

    def _load_runtime_docs(self) -> list[RagDocument]:
        if not RUNTIME_FILE.exists():
            return []
        # Last write wins per attack shape. The file is append-only, so a
        # re-triage that reached a different conclusion is a later line for the
        # same signature and must supersede the earlier one. Keeping the first
        # (the previous behaviour) pins whichever verdict happened to be
        # reached first, including one an operator has since corrected.
        by_signature: dict[str, RagDocument] = {}
        try:
            with RUNTIME_FILE.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        payload = json.loads(line)
                        by_signature[_runtime_doc_signature(payload)] = RagDocument(**payload)
                    except Exception:
                        continue
        except Exception as exc:
            logger.warning(f"RAG runtime load failed: {exc}")
        return list(by_signature.values())

    # ---- Public API -----------------------------------------------------

    def build(self, force: bool = False) -> None:
        """Re-index the corpus from disk. Idempotent unless force=True."""
        with self._lock:
            if not force and self._keyword.size > 0:
                return
            RAG_DIR.mkdir(parents=True, exist_ok=True)
            self._keyword.reset()
            stable_docs: list[RagDocument] = []
            runtime_docs: list[RagDocument] = []

            for path in self._iter_seed_files():
                try:
                    text = path.read_text(encoding="utf-8", errors="replace")
                except Exception as exc:
                    logger.warning(f"RAG seed read failed for {path}: {exc}")
                    continue
                source = "sop" if PLAYBOOKS_PATH in path.parents else "rd"
                try:
                    rel = str(path.relative_to(PROJECT_ROOT))
                except ValueError:
                    # Path lives outside the project (test vaults, custom mounts).
                    rel = str(path)
                mtime = path.stat().st_mtime
                for doc in _chunk_document(rel, text, source, str(path), path.name, mtime):
                    self._keyword.add(doc)
                    stable_docs.append(doc)

            for doc in self._load_runtime_docs():
                self._keyword.add(doc)
                runtime_docs.append(doc)

            # Persist a flat corpus snapshot for debugging / external use.
            all_docs = stable_docs + runtime_docs
            try:
                CORPUS_FILE.write_text(
                    json.dumps(
                        [
                            {
                                "doc_id": d.doc_id,
                                "source": d.source,
                                "path": d.path,
                                "length": len(d.text),
                            }
                            for d in all_docs
                        ],
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            except Exception as exc:
                logger.warning(f"RAG corpus snapshot save failed: {exc}")

            # Embedding index: build the cache from the STABLE corpus only so
            # the FAISS cache stays valid as long as no SOP/vault file is
            # edited. Runtime docs (which grow on every triage) are then added
            # incrementally via add(), cheap (~50ms each) and never triggers a
            # full re-encode. Without this split, every new runtime doc would
            # invalidate the corpus_hash and force a multi-minute re-encode of
            # the entire 8000+ doc corpus on every restart.
            embeddings_ok = self._embed.build(stable_docs)
            for doc in runtime_docs:
                self._embed.add(doc)
            self._built_at = time.time()
            logger.info(
                f"RAG built: {len(stable_docs)} stable + {len(runtime_docs)} runtime "
                f"= {len(all_docs)} docs (embeddings={embeddings_ok})"
            )

    def search(
        self,
        query: str,
        top_k: int = 3,
        only_sops: bool = False,
    ) -> list[dict[str, Any]]:
        """Return the top_k most relevant docs as serialisable dicts.

        The source restriction is pushed into the indexes rather than applied
        to their output. Filtering afterwards is what made playbook retrieval
        collapse: the runtime corpus is an order of magnitude larger than the
        20 SOPs, so it owned the global top-k and the SOP filter had nothing
        left to keep. Measured on production before the fix, 47 of 3,593
        LLM-path decisions cited a real SOP.
        """
        sources = {"sop"} if only_sops else None
        with self._lock:
            if self._keyword.size == 0:
                self.build()
            # Fetch deeper than top_k because two later steps discard: the
            # runtime cap and the per-playbook dedupe. A playbook is indexed as
            # several sections now, so a top_k*2 fetch could return six chunks
            # of the same SOP and dedupe down to one result.
            fetch = max(top_k * 6, 12)
            # Prefer embedding similarity when available
            embed_hits = self._embed.search(query, top_k=fetch, sources=sources)
            keyword_hits = self._keyword.search(query, top_k=fetch, sources=sources)
            primary = embed_hits or keyword_hits
            if not primary and query.strip() and not only_sops:
                raise RuntimeError(
                    "[RAG] Blind triage: no relevant documents found in either "
                    "embedding or keyword index. Ensure FAISS index is built and docs are seeded."
                )
            if not only_sops:
                primary = _cap_runtime_docs(primary, top_k)
            # Playbooks are indexed per section, so several chunks of one SOP
            # can rank together. Collapse to the best section per file before
            # truncating, or a single well-matched playbook fills every slot.
            primary = _dedupe_by_filename(primary, top_k)
            primary = primary[:top_k]
            return [
                {
                    "doc_id": d.doc_id,
                    "source": d.source,
                    "path": d.path,
                    "score": round(float(s), 4),
                    "snippet": _make_snippet(d.text, query),
                    "metadata": d.metadata,
                }
                for d, s in primary
            ]

    def search_playbooks_only(self, query: str, top_k: int = 3) -> list[dict[str, Any]]:
        return self.search(query, top_k=top_k, only_sops=True)

    def add_runtime_doc(
        self,
        text: str,
        source: str = "runtime",
        metadata: dict[str, Any] | None = None,
        doc_id: str | None = None,
        persist: bool = True,
    ) -> str:
        """Append a new doc to the live corpus. Returns its doc_id."""
        if not text or not text.strip():
            return ""
        with self._lock:
            now = time.time()
            doc_id = doc_id or f"runtime/{int(now * 1000)}"
            doc = RagDocument(
                doc_id=doc_id,
                text=text,
                source=source,
                metadata=metadata or {},
                added_at=now,
            )
            if persist:
                existing = _find_runtime_duplicate(doc)
                if existing:
                    return existing
                # Cap per IP: evict the oldest doc for this IP if at the limit,
                # so one noisy attacker cannot dominate the runtime corpus.
                ip = (metadata or {}).get("ip")
                if ip and _count_runtime_docs_for_ip(str(ip)) >= RUNTIME_DOCS_MAX_PER_IP:
                    _evict_oldest_runtime_for_ip(str(ip))
            self._keyword.add(doc)
            self._embed.add(doc)
            if persist:
                try:
                    RAG_DIR.mkdir(parents=True, exist_ok=True)
                    with RUNTIME_FILE.open("a", encoding="utf-8") as fh:
                        fh.write(
                            json.dumps(
                                {
                                    "doc_id": doc.doc_id,
                                    "text": doc.text,
                                    "source": doc.source,
                                    "path": doc.path,
                                    "metadata": doc.metadata,
                                    "added_at": doc.added_at,
                                }
                            )
                            + "\n"
                        )
                except Exception as exc:
                    logger.warning(f"RAG runtime persist failed: {exc}")
                else:
                    self._prune_runtime_file()
            return doc_id

    def _prune_runtime_file(self) -> None:
        """Keep only the most recent RUNTIME_DOCS_MAX_LINES deduplicated lines."""
        try:
            if not RUNTIME_FILE.exists():
                return
            lines = RUNTIME_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
            if len(lines) <= RUNTIME_DOCS_MAX_LINES:
                return
            seen: set[str] = set()
            kept: list[str] = []
            for line in reversed(lines):
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                    sig = _runtime_doc_signature(payload)
                except Exception:
                    continue
                if sig not in seen:
                    seen.add(sig)
                    kept.append(line)
                if len(kept) >= RUNTIME_DOCS_MAX_LINES:
                    break
            kept.reverse()
            RUNTIME_FILE.write_text("\n".join(kept) + "\n", encoding="utf-8")
            logger.info(f"[RAG] runtime_docs.jsonl pruned to {len(kept)} lines")
        except Exception as exc:
            logger.warning(f"[RAG] runtime_docs prune failed: {exc}")

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return self._stats_locked()

    def _stats_locked(self) -> dict[str, Any]:
        """Caller must already hold `self._lock`. See `rag_stats_if_built`."""
        return {
            "documents": self._keyword.size,
            "embeddings_enabled": bool(
                _HAS_ST and _HAS_FAISS and self._embed._faiss_index is not None
            ),
            "embedding_model": EMBEDDING_MODEL if _HAS_ST else None,
            "built_at": self._built_at,
        }


def _make_snippet(text: str, query: str, width: int = 320) -> str:
    """Extract a small window of text around the first query token hit."""
    if not text:
        return ""
    q_toks = _tokenize(query)
    low = text.lower()
    pos = -1
    for tok in q_toks:
        idx = low.find(tok)
        if idx >= 0:
            pos = idx
            break
    if pos < 0:
        return text[:width].strip()
    start = max(0, pos - width // 2)
    end = min(len(text), start + width)
    return text[start:end].strip()


def _runtime_doc_signature(payload: RagDocument | dict[str, Any]) -> str:
    """Stable dedup signature for runtime docs.

    Ignores volatile fields (timestamp, alert_id, the full reasoning text) so
    that two triages of the SAME attack shape (same alert_type + uri + payload)
    collapse to one signature. Without this, every triage produced a unique
    signature (because reasoning text and alert_id differ) and the runtime
    corpus grew unbounded with semantic duplicates; one IP alone generated
    41% of the corpus.
    """
    # Duck-typed rather than isinstance(payload, RagDocument): the test suite
    # reloads this module, which rebinds RagDocument to a new class object, and
    # any instance created before that reload then fails the isinstance check
    # and falls into the dict branch, where .get does not exist. Asking for the
    # attribute works for both shapes and cannot go stale.
    metadata = getattr(payload, "metadata", None)
    if metadata is None and isinstance(payload, dict):
        metadata = payload.get("metadata")
    metadata = metadata or {}
    # Prefer the structured fields populated by soc_agent's _feed_rag_with_decision
    # (kind, alert_type, uri, payload). Fall back to empty so the signature is
    # still defined for legacy/external runtime docs that lack these fields.
    kind = str(metadata.get("kind") or "")
    alert_type = str(metadata.get("alert_type") or "")
    uri = str(metadata.get("uri") or "")
    payload_sig = str(metadata.get("payload") or "")
    # `status` is deliberately NOT part of the key. It used to be, which meant
    # re-triaging the same alert to a different conclusion appended a second
    # document instead of replacing the first, and both stayed retrievable. The
    # nuclei alert documented as FN#1 existed in the live index as a
    # False_Positive doc and a True_Positive doc at the same time, so a verdict
    # known to be wrong was standing evidence for the next similar alert. The
    # signature identifies the attack shape; the verdict is what may change.
    raw = f"{kind}|{alert_type}|{uri}|{payload_sig}"
    return hashlib.sha1(raw.encode("utf-8", errors="replace")).hexdigest()


def _find_runtime_duplicate(doc: RagDocument) -> str | None:
    """doc_id of the newest stored doc with the same signature AND verdict.

    A stored doc that reached a *different* verdict is not a duplicate but a
    superseded one, so it is not reported here: the caller appends the new doc
    and _load_runtime_docs keeps the later line. Reporting it would freeze the
    first conclusion the agent ever reached about an attack shape.
    """
    if not RUNTIME_FILE.exists():
        return None
    wanted = _runtime_doc_signature(doc)
    wanted_status = str((doc.metadata or {}).get("status") or "")
    found: str | None = None
    try:
        with RUNTIME_FILE.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except Exception:
                    continue
                if _runtime_doc_signature(payload) != wanted:
                    continue
                status = str((payload.get("metadata") or {}).get("status") or "")
                if status != wanted_status:
                    # Later verdict differs: let the caller supersede it.
                    found = None
                    continue
                found = str(payload.get("doc_id") or "").strip() or doc.doc_id
    except Exception as exc:
        logger.warning(f"RAG runtime duplicate scan failed: {exc}")
    return found


def _count_runtime_docs_for_ip(ip: str) -> int:
    """Count persisted runtime docs whose metadata.ip matches."""
    if not RUNTIME_FILE.exists():
        return 0
    n = 0
    try:
        with RUNTIME_FILE.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    payload = json.loads(line)
                except Exception:
                    continue
                if (payload.get("metadata") or {}).get("ip") == ip:
                    n += 1
    except Exception:
        pass
    return n


def _evict_oldest_runtime_for_ip(ip: str) -> None:
    """Rewrite the runtime file without the oldest doc for the given IP.

    Called when an IP reaches RUNTIME_DOCS_MAX_PER_IP so one noisy attacker
    cannot dominate the corpus.
    """
    if not RUNTIME_FILE.exists():
        return
    try:
        lines: list[str] = []
        evict_idx = -1
        with RUNTIME_FILE.open("r", encoding="utf-8") as fh:
            for i, line in enumerate(fh):
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    payload = json.loads(stripped)
                except Exception:
                    lines.append(stripped)
                    continue
                if (payload.get("metadata") or {}).get("ip") == ip and evict_idx < 0:
                    # First (oldest) match for this IP; mark for eviction.
                    evict_idx = len(lines)
                lines.append(stripped)
        if evict_idx >= 0:
            lines.pop(evict_idx)
            RUNTIME_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
    except Exception as exc:
        logger.warning(f"RAG runtime per-IP eviction failed: {exc}")


# Singleton

_INSTANCE: RagAgent | None = None
_INSTANCE_LOCK = threading.Lock()
# True only once a build has returned. `_INSTANCE` alone is not a readiness
# signal: get_rag() assigns it before calling build(), and build() holds the
# instance lock for its whole run, so a reader that trusted `_INSTANCE is not
# None` would block for the entire build instead of skipping it.
_READY = False

_UNBUILT_STATS: dict[str, Any] = {
    "ready": False,
    "documents": 0,
    "embeddings_enabled": False,
    "embedding_model": None,
    "built_at": 0.0,
}


def get_rag() -> RagAgent:
    """Return the singleton, building the corpus on first call.

    That build takes 70-90s on the VPS. Only call this from a caller that
    actually needs to search, and never from a coroutine; use
    `asyncio.to_thread`. To merely report the index state, use
    `rag_stats_if_built`.
    """
    global _INSTANCE, _READY
    with _INSTANCE_LOCK:
        if _INSTANCE is None:
            _INSTANCE = RagAgent()
            _INSTANCE.build()
            _READY = True
        return _INSTANCE


def rag_stats_if_built() -> dict[str, Any]:
    """Report the index state without ever building it or waiting on a build.

    A dashboard tile wanting the document count must not be able to construct
    the entire corpus. On 2026-08-14 it could: /api/soc/kpis called get_rag()
    directly on the event loop, the first visit after a restart paid the full
    build, and the single uvicorn worker served nothing for 83 seconds. The
    three other /api/soc/* calls returned in the same millisecond, having spent
    all of it queued behind a document count.

    `ready` is False while the index is absent, mid-build, or being force-
    rebuilt; callers render that as "not available yet", never as zero.
    """
    inst = _INSTANCE
    if inst is None or not _READY:
        return dict(_UNBUILT_STATS)
    # rebuild_rag() holds this lock for the whole rebuild. Take it only if it
    # is free, so a stats read can never inherit a build's latency.
    if not inst._lock.acquire(blocking=False):
        return dict(_UNBUILT_STATS)
    try:
        return {"ready": True, **inst._stats_locked()}
    finally:
        inst._lock.release()


def warm_rag() -> None:
    """Build the index ahead of the first caller, off every request path.

    Without this, whichever caller arrives first pays the build. In production
    that was an operator opening /soc.
    """
    started = time.time()
    stats = get_rag().stats()
    logger.info(
        f"RAG warm complete in {time.time() - started:.1f}s "
        f"({stats['documents']} docs, embeddings={stats['embeddings_enabled']})"
    )


def rebuild_rag() -> None:
    """Force rebuild, useful after SOPs are edited."""
    rag = get_rag()
    rag.build(force=True)
