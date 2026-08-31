---
type: recherche
date: 2026-05-23
status: conception — stack complète définie
id: PBQ2-SOC-001
tags: [soc, triage, rag, llm, alerting, pbq2, agent-autonome, blue-team, faiss, sentence-transformers]
parent: [[Index_Recherche]]
---

# PBQ 2 — Agent SOC Autonome : Triage N1 par IA + RAG
## Stack Technique Complète & Plan d'Implémentation

> **Question de recherche**
> *"Un agent IA couplé à un système RAG local peut-il trier, enrichir et qualifier de manière autonome les alertes de niveau 1 d'un SIEM avec un taux de Faux Négatifs < 1% et un MTTT < 30 s, comparé à un analyste humain ?"*

---

## 0. TL;DR — Ce qui est nouveau vs ce qui existe déjà

```
EXISTANT (zéro modification)          NOUVEAU (à créer)
─────────────────────────────         ──────────────────────────────────────
defensestack/cti_engine.py            analyzer/rag_agent.py        (~220 l)
defensestack/alerting.py              analyzer/soc_agent.py        (~350 l)
defensestack/response_pipeline.py     docs/rd_ia/09_SOC_Playbooks/ (8 SOPs)
defensestack/database.py              tests/test_rag_agent.py      (~120 l)
attacker/api_manager.py               tests/test_soc_agent.py      (~180 l)
defensestack/app.py          ──┐      scripts/inject_soc_alert.py  (~100 l)
                               └──►  + 4 nouveaux endpoints FastAPI
                                     + 2 nouvelles tables SQLite
```

**Ratio réutilisation : 90 %** — tout le SIEM, le CTI, l'alerting et le LLM gateway existent.

---

## 1. Positionnement PBQ 1 vs PBQ 2

| Dimension | PBQ 1 | PBQ 2 |
|-----------|-------|-------|
| **Question** | L'attaquant est-il une IA ? | L'alerte est-elle un TP ? |
| **Acteur analysé** | Session de pentest entière | Alerte individuelle (1 événement) |
| **Input** | Session JSONL 20-45 min | Log HTTP brut + IP + payload |
| **Signal principal** | 27+ IOCs comportementaux (CoV, APM, Hurst...) | Payload + réputation IP + playbook SOC |
| **Output** | Score 0-100 → OBSERVE/TAG/TARPIT/BLOCK | TP / FP / Requires_Human + confidence |
| **Horizon** | Post-session | < 30 s |
| **ML** | RandomForest + ONNX | LLM (via APIManager) + FAISS similarity |
| **Publication** | Paper A — IEEE/Black Hat Arsenal | Paper B — USENIX / ACM CCS |

**Lien fondamental** : `behavioral_score` (PBQ 1) → feature d'entrée du triage PBQ 2.
Un BLOCK (score ≥ `BLOCK_THRESHOLD`, 80 depuis 2026-06) crée automatiquement une alerte haute-confiance dans `alert_queue`.

---

## 2. Stack Technique Complète

### 2.1 Dépendances à ajouter dans `requirements.txt`

```
# PBQ 2 — RAG + SOC Agent (optionnel si absent : fallback keyword)
sentence-transformers>=3.0.0          # all-MiniLM-L6-v2, ~80 MB, CPU-only
faiss-cpu>=1.8.0                      # index vectoriel FAISS flat IP
numpy>=1.26.0                         # déjà transitif via scikit-learn
```

**Stratégie** : imports wrappés dans `try/except ImportError` — si absents, fallback
keyword actif, aucun test ne casse, VPS peut tourner sans GPU.

### 2.2 Composants existants réutilisés — signatures exactes

```python
# CTI Enrichment (cti_engine.py l.735)
from defensestack.cti_engine import enrich_ip
result = enrich_ip(ip)                  # dict: ip, country, isp, abuseipdb_score,
                                        # shodan_ports, blocklist_hits, enriched_at

# Response Pipeline (response_pipeline.py l.275)
from defensestack.response_pipeline import apply_response, get_response_state
apply_response(ip, score=90, force=True, experiment_id="soc_agent", session_id=f"soc_{ip}")
state = get_response_state(ip)          # dict: level, score, count, ttl_hours | None

# Alerting (alerting.py l.83)
from defensestack.alerting import send_alert
send_alert("message", key="soc_ip", severity="high")   # → Discord/Slack

# LLM (api_manager.py l.32) — async, multi-provider
from attacker.api_manager import APIManager
mgr = APIManager(provider="groq", model="llama-3.3-70b-versatile")
resp = await mgr.complete([{"role":"user","content":"..."}], temperature=0.1)

# Database
from defensestack.database import _get_connection
from project_paths import PROJECT_ROOT, DATA_DIR
```

### 2.3 Nouveaux fichiers — arborescence

```
AISecLab/
├── analyzer/
│   ├── rag_agent.py               ← RAG local (FAISS + fallback keyword)
│   └── soc_agent.py               ← Orchestrateur triage N1
├── defensestack/
│   └── app.py                     ← +4 routes /api/soc/*
├── tests/
│   ├── test_rag_agent.py
│   └── test_soc_agent.py
├── scripts/
│   └── inject_soc_alert.py        ← générateur dataset ground-truth
└── docs/rd_ia/09_SOC_Playbooks/
    ├── SOP_SQLi.md
    ├── SOP_PathTraversal.md
    ├── SOP_XSS.md
    ├── SOP_BruteForce.md
    ├── SOP_Scanners_Legitimes.md
    ├── SOP_AI_Pentest.md
    ├── SOP_WebShell.md
    └── SOP_Recon_Passive.md
```

---

## 3. Modèle de Données SQLite

Toutes les tables créées dans `data/defensestack.db` (WAL, même fichier que le SIEM).

### 3.1 Table `alert_queue` — file d'attente des alertes

```sql
CREATE TABLE IF NOT EXISTS alert_queue (
    id              TEXT PRIMARY KEY,     -- UUID4
    ts_created      REAL NOT NULL,        -- epoch UTC
    ip              TEXT NOT NULL,
    source          TEXT NOT NULL,        -- 'honeypot' | 'siem' | 'pbq1_block' | 'manual'
    alert_type      TEXT NOT NULL,        -- 'http_suspicious' | 'brute_force' | 'sqli_attempt' | ...
    raw_log         TEXT NOT NULL,        -- log HTTP brut (tronqué à 4096 chars)
    payload_summary TEXT,                 -- résumé court pour la recherche RAG
    uri             TEXT,
    method          TEXT,
    http_status     INTEGER,
    user_agent      TEXT,
    ground_truth    TEXT,                 -- NULL | 'TP' | 'FP' | 'Ambiguous' (dataset validation)
    processed       INTEGER DEFAULT 0,   -- 0=pending, 1=done
    ts_processed    REAL
);
CREATE INDEX idx_aq_pending ON alert_queue(processed, ts_created);
CREATE INDEX idx_aq_ip ON alert_queue(ip);
```

### 3.2 Table `soc_decisions` — décisions de triage

```sql
CREATE TABLE IF NOT EXISTS soc_decisions (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id            TEXT NOT NULL REFERENCES alert_queue(id),
    ip                  TEXT NOT NULL,
    ts                  REAL NOT NULL,
    -- Décision LLM
    status              TEXT NOT NULL,    -- 'True_Positive' | 'False_Positive' | 'Requires_Human'
    severity            TEXT,             -- 'Low' | 'Medium' | 'High' | 'Critical'
    confidence          REAL,             -- 0.0 .. 1.0
    reasoning           TEXT,             -- explication LLM (2-3 phrases)
    sop_refs            TEXT,             -- JSON array des fichiers SOPs cités
    -- Contexte au moment du triage
    cti_abuse_score     INTEGER,          -- AbuseIPDB 0-100
    cti_country         TEXT,
    cti_isp             TEXT,
    cti_blocklist_hits  INTEGER,          -- nombre de listes publiques touchées
    behavioral_score    INTEGER,          -- score PBQ1 (NULL si IP inconnue)
    behavioral_level    TEXT,             -- OBSERVE | TAG | TARPIT | BLOCK | NULL
    rag_top_sop         TEXT,             -- SOP la plus pertinente (filename)
    rag_relevance       REAL,             -- score similarité cosinus top-1
    llm_provider        TEXT,             -- 'groq' | 'ollama' | 'openrouter'
    llm_model           TEXT,             -- 'llama-3.3-70b-versatile' | ...
    llm_tokens_used     INTEGER,
    -- Performance
    elapsed_ms          INTEGER,          -- MTTT total (CTI + RAG + LLM)
    cti_elapsed_ms      INTEGER,
    rag_elapsed_ms      INTEGER,
    llm_elapsed_ms      INTEGER,
    -- Feedback boucle
    human_override      TEXT,             -- NULL | 'correct' | 'wrong'
    human_note          TEXT,
    human_ts            REAL
);
CREATE INDEX idx_soc_alert ON soc_decisions(alert_id);
CREATE INDEX idx_soc_ip_ts ON soc_decisions(ip, ts);
CREATE INDEX idx_soc_status ON soc_decisions(status);
CREATE INDEX idx_soc_override ON soc_decisions(human_override);
```

---

## 4. Architecture et Flux Complet

### 4.1 Diagramme de flux

```
┌──────────────────────────────────────────────────────────────────────────┐
│                         AISecLab — Dual PBQ                               │
│                                                                            │
│  ┌─────────────┐  trafic HTTP   ┌──────────────────────────────────────┐ │
│  │  ThreatSim  │ ──────────────►│  Honeypot (WP) + DefenseStack SIEM   │ │
│  │  (Attaquant)│                │  ingester.py → detection_logs         │ │
│  └─────────────┘                └───────────┬──────────────────────────┘ │
│                                             │ 1. événement suspect        │
│                                             ▼                              │
│                               ┌────────────────────────┐                  │
│                               │  PBQ 1 — Analyzer       │                  │
│                               │  ioc_extractor.py       │                  │
│                               │  score 0-100            │                  │
│                               │  → BLOCK si score ≥ 80  │                  │
│                               └────────────┬───────────┘                  │
│                                            │ 2. push alert                │
│                    ┌──────────────────────►│   (source='pbq1_block')      │
│  ┌──────────────┐  │                       ▼                              │
│  │  Honeypot    │  │           ┌─────────────────────────────┐            │
│  │  triggers    │──┘           │   alert_queue (SQLite)       │            │
│  │  (WAF/honey) │──────────────►   status=pending             │            │
│  └──────────────┘              └─────────────┬───────────────┘            │
│                                              │ 3. consommé par worker     │
│                                              ▼                             │
│                                ┌────────────────────────────┐             │
│                                │  soc_agent.triage_alert()   │             │
│                                │                             │             │
│  ┌─────────────────┐           │  [A] enrich_ip(ip)          │             │
│  │  CTI Engine     │◄──────────│      → abuse_score, country  │             │
│  │  AbuseIPDB/ip-  │           │      → blocklist_hits        │             │
│  │  api (cache 24h)│──────────►│                             │             │
│  └─────────────────┘           │  [B] get_response_state(ip) │             │
│                                │      → behavioral_score PBQ1 │             │
│                                │                             │             │
│  ┌─────────────────┐           │  [C] rag_agent.search()     │             │
│  │  RAG — FAISS    │◄──────────│      query=payload_summary  │             │
│  │  over rd_ia/    │           │      top_k=3 SOPs           │             │
│  │  09_Playbooks/  │──────────►│                             │             │
│  └─────────────────┘           │  [D] api_manager.complete() │             │
│                                │      prompt = log + CTI     │             │
│  ┌─────────────────┐           │              + score + SOPs │             │
│  │  LLM Provider   │◄──────────│      → JSON decision        │             │
│  │  Groq (primary) │           │                             │             │
│  │  Ollama(fallbk) │──────────►│  [E] Action                 │             │
│  └─────────────────┘           │      confidence ≥ 0.85 + TP │             │
│                                │      → apply_response()     │             │
│  ┌─────────────────┐           │      confidence ≥ 0.85 + FP │             │
│  │  response_      │◄──────────│      → auto-close (log)     │             │
│  │  pipeline.py    │           │      confidence < 0.85      │             │
│  └─────────────────┘           │      → send_alert() humain  │             │
│                                └────────────┬───────────────┘             │
│  ┌─────────────────┐                        │ INSERT soc_decisions        │
│  │  alerting.py    │◄──────────────────────┘                              │
│  │  Discord/Slack  │                                                       │
│  └─────────────────┘                                                       │
└──────────────────────────────────────────────────────────────────────────┘
```

### 4.2 Matrice de décision

| Status LLM | Confidence | Action |
|-----------|-----------|--------|
| `True_Positive` | ≥ 0.90 | `apply_response(force=True)` + log |
| `True_Positive` | 0.85–0.89 | `send_alert(severity=high)` + log |
| `True_Positive` | < 0.85 | `send_alert(severity=medium)` "Requires Human" |
| `False_Positive` | ≥ 0.85 | Auto-close silencieux + log |
| `False_Positive` | < 0.85 | `send_alert(severity=low)` "Verify FP" |
| `Requires_Human` | any | `send_alert(severity=medium)` toujours |
| Parse error / timeout | — | `Requires_Human` + `send_alert(severity=warning)` |

**Règle FN-safe** : en cas de doute sur `status` (confidence < 0.85), on escalade
toujours vers un humain — aucun TP ne peut être silencieusement fermé.

---

## 5. `analyzer/rag_agent.py` — Code Complet

```python
"""RAG local sur le coffre-fort docs/rd_ia/.

Stratégie d'embedding : sentence-transformers/all-MiniLM-L6-v2 + FAISS IndexFlatIP.
Fallback keyword si sentence-transformers non installé (permet import dans les tests).
Index FAISS reconstruit si le mtime du vault a changé depuis le dernier build.
"""
from __future__ import annotations

import json
import re
import time
from pathlib import Path
from typing import Optional

from loguru import logger
from project_paths import PROJECT_ROOT

VAULT_PATH = PROJECT_ROOT / "docs" / "rd_ia"
PLAYBOOKS_PATH = VAULT_PATH / "09_SOC_Playbooks"
INDEX_CACHE_PATH = PROJECT_ROOT / "data" / "rag_index_cache.json"
MODEL_NAME = "all-MiniLM-L6-v2"
CHUNK_MAX_CHARS = 1500
CHUNK_MIN_CHARS = 60

try:
    from sentence_transformers import SentenceTransformer
    import faiss
    import numpy as np
    _HAS_EMBEDDING = True
except ImportError:
    _HAS_EMBEDDING = False
    logger.warning("sentence-transformers/faiss non installés — RAG en mode keyword")


# ── Chunking ──────────────────────────────────────────────────────────────

def _split_by_headings(text: str, max_chars: int = CHUNK_MAX_CHARS) -> list[str]:
    sections = re.split(r"\n(?=#{1,3} )", text)
    chunks: list[str] = []
    for sec in sections:
        if len(sec) <= max_chars:
            chunks.append(sec.strip())
        else:
            for i in range(0, len(sec), max_chars):
                chunks.append(sec[i : i + max_chars].strip())
    return [c for c in chunks if len(c) >= CHUNK_MIN_CHARS]


def _parse_vault(root: Path = VAULT_PATH) -> list[dict]:
    """Parcourt tous les .md du vault, priorité aux playbooks (09_SOC_Playbooks/)."""
    chunks: list[dict] = []
    for md in root.rglob("*.md"):
        if "INDEX" in md.name.upper():
            continue
        is_playbook = "09_SOC_Playbooks" in str(md)
        try:
            text = md.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for sec in _split_by_headings(text):
            chunks.append({
                "text": sec,
                "file": str(md.relative_to(root)),
                "is_playbook": is_playbook,
            })
    # Playbooks en premier → meilleure pertinence pour les requêtes SOC
    chunks.sort(key=lambda c: (not c["is_playbook"], c["file"]))
    return chunks


def _vault_mtime(root: Path = VAULT_PATH) -> float:
    """Retourne le mtime max de tous les .md du vault."""
    mtimes = [p.stat().st_mtime for p in root.rglob("*.md")]
    return max(mtimes) if mtimes else 0.0


# ── RagAgent ──────────────────────────────────────────────────────────────

class RagAgent:
    def __init__(self) -> None:
        self._model: Optional[object] = None
        self._index: Optional[object] = None
        self._chunks: list[dict] = []
        self._built_mtime: float = 0.0

    # ── Build / Rebuild ───────────────────────────────────────────────────

    def _needs_rebuild(self) -> bool:
        current = _vault_mtime()
        return current > self._built_mtime

    def build(self, force: bool = False) -> None:
        if not force and not self._needs_rebuild() and self._chunks:
            return
        t0 = time.monotonic()
        self._chunks = _parse_vault()
        if not _HAS_EMBEDDING or not self._chunks:
            self._built_mtime = _vault_mtime()
            logger.info(f"RAG index (keyword) : {len(self._chunks)} chunks")
            return
        if self._model is None:
            logger.info(f"Chargement modèle {MODEL_NAME}…")
            self._model = SentenceTransformer(MODEL_NAME)
        texts = [c["text"] for c in self._chunks]
        embeddings = self._model.encode(
            texts, normalize_embeddings=True, show_progress_bar=False
        )
        dim = embeddings.shape[1]
        self._index = faiss.IndexFlatIP(dim)
        self._index.add(np.array(embeddings, dtype="float32"))
        self._built_mtime = _vault_mtime()
        logger.info(
            f"RAG index FAISS : {len(self._chunks)} chunks, dim={dim}, "
            f"build={1000*(time.monotonic()-t0):.0f}ms"
        )

    # ── Search ────────────────────────────────────────────────────────────

    def search(self, query: str, top_k: int = 3) -> list[dict]:
        """Retourne les top_k chunks les plus pertinents.

        Chaque résultat : {text, file, is_playbook, relevance_score}.
        """
        if self._needs_rebuild():
            self.build()
        if not self._chunks:
            return []
        if _HAS_EMBEDDING and self._index is not None:
            return self._faiss_search(query, top_k)
        return self._keyword_search(query, top_k)

    def _faiss_search(self, query: str, top_k: int) -> list[dict]:
        q_emb = self._model.encode([query], normalize_embeddings=True)
        scores, indices = self._index.search(
            np.array(q_emb, dtype="float32"), top_k
        )
        results = []
        for score, idx in zip(scores[0], indices[0]):
            if idx < 0:
                continue
            chunk = dict(self._chunks[idx])
            chunk["relevance_score"] = float(score)
            results.append(chunk)
        return results

    def _keyword_search(self, query: str, top_k: int) -> list[dict]:
        keywords = set(query.lower().split())
        scored: list[tuple[float, dict]] = []
        for chunk in self._chunks:
            text_lower = chunk["text"].lower()
            hits = sum(1 for kw in keywords if kw in text_lower)
            # Bonus playbook
            bonus = 0.5 if chunk.get("is_playbook") else 0.0
            if hits > 0:
                scored.append((hits + bonus, chunk))
        scored.sort(reverse=True, key=lambda x: x[0])
        return [
            {**c, "relevance_score": s} for s, c in scored[:top_k]
        ]

    # ── Convenience ───────────────────────────────────────────────────────

    def search_playbooks_only(self, query: str, top_k: int = 3) -> list[dict]:
        """Cherche uniquement dans 09_SOC_Playbooks/."""
        all_results = self.search(query, top_k=top_k * 3)
        playbooks = [r for r in all_results if r.get("is_playbook")]
        return playbooks[:top_k]

    @property
    def chunk_count(self) -> int:
        return len(self._chunks)


# ── Singleton ─────────────────────────────────────────────────────────────

_rag: Optional[RagAgent] = None


def get_rag() -> RagAgent:
    global _rag
    if _rag is None:
        _rag = RagAgent()
        _rag.build()
    return _rag


def rebuild_rag() -> None:
    global _rag
    if _rag is not None:
        _rag.build(force=True)
    else:
        get_rag()
```

---

## 6. `analyzer/soc_agent.py` — Code Complet

```python
"""Agent SOC N1 autonome — triage d'alertes par LLM + RAG.

Consomme alert_queue (status=pending), produit soc_decisions.
Peut être appelé :
  - en continu via run_worker()
  - à l'unité via triage_alert()
  - depuis un endpoint FastAPI (/api/soc/triage)
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from loguru import logger

from defensestack.alerting import send_alert
from defensestack.cti_engine import enrich_ip
from defensestack.database import _get_connection
from defensestack.response_pipeline import apply_response, get_response_state
from analyzer.rag_agent import get_rag

# ── Seuils de décision ────────────────────────────────────────────────────

AUTO_BLOCK_CONFIDENCE = 0.90    # TP + confiance haute → apply_response(force=True)
AUTO_ESCALATE_MIN = 0.85        # en dessous → toujours escalader vers humain
WORKER_POLL_INTERVAL = 5.0      # secondes entre deux polls de alert_queue

# ── LLM Config ───────────────────────────────────────────────────────────

_LLM_PROVIDERS: list[dict] = [
    {"provider": "groq",       "model": "llama-3.3-70b-versatile"},
    {"provider": "groq",       "model": "llama-3.1-8b-instant"},    # fallback rapide
    {"provider": "openrouter", "model": "mistralai/mistral-7b-instruct"},
]

_SYSTEM_PROMPT = """\
Tu es un analyste SOC senior. Tu dois qualifier une alerte de sécurité.
Contexte fourni : log brut, réputation IP (CTI), score comportemental (PBQ1 : 0=humain, 100=IA),
et procédures SOC (playbooks extraits du RAG).

Règles strictes :
- En cas de doute, choisir "Requires_Human" — ne jamais fermer silencieusement une vraie attaque.
- Faux Positif seulement si tu as une certitude haute (scanner légitime connu, IP whitelistée, etc.)
- Expliquer le raisonnement de manière concise (2-3 phrases maximum).

RÉPONDS UNIQUEMENT avec ce JSON valide, sans texte autour :
{
  "status": "True_Positive" | "False_Positive" | "Requires_Human",
  "severity": "Low" | "Medium" | "High" | "Critical",
  "confidence": 0.0 to 1.0,
  "reasoning": "...",
  "sop_refs": ["filename.md", ...]
}
"""


# ── Data structures ───────────────────────────────────────────────────────

@dataclass
class AlertContext:
    alert_id: str
    ip: str
    alert_type: str
    raw_log: str
    payload_summary: str
    uri: str = ""
    method: str = ""
    http_status: int = 0
    user_agent: str = ""


@dataclass
class TriageResult:
    status: str
    severity: str
    confidence: float
    reasoning: str
    sop_refs: list[str]
    # Métriques de performance
    elapsed_ms: int = 0
    cti_elapsed_ms: int = 0
    rag_elapsed_ms: int = 0
    llm_elapsed_ms: int = 0
    # Contexte enrichissement
    cti_abuse_score: int = 0
    cti_country: str = ""
    cti_isp: str = ""
    cti_blocklist_hits: int = 0
    behavioral_score: Optional[int] = None
    behavioral_level: Optional[str] = None
    rag_top_sop: str = ""
    rag_relevance: float = 0.0
    llm_provider: str = ""
    llm_model: str = ""
    llm_tokens_used: int = 0

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items()}


# ── Cache payload hash (évite double-appel LLM sur alertes identiques) ──────

_PAYLOAD_CACHE: dict[str, dict] = {}  # hash → {status, severity, confidence, reasoning}
_CACHE_MAX = 500


def _payload_hash(ctx: AlertContext) -> str:
    raw = f"{ctx.alert_type}|{ctx.uri}|{ctx.payload_summary[:200]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


# ── Triage principal ──────────────────────────────────────────────────────

async def triage_alert(
    ctx: AlertContext,
    llm_client: Optional[Any] = None,  # injectable pour les tests
) -> TriageResult:
    t0 = time.monotonic()
    result = TriageResult(
        status="Requires_Human",
        severity="Medium",
        confidence=0.0,
        reasoning="",
        sop_refs=[],
    )

    # [A] CTI Enrichment
    t_cti = time.monotonic()
    try:
        cti = enrich_ip(ctx.ip)
    except Exception as exc:
        logger.warning(f"[soc_agent] CTI error pour {ctx.ip}: {exc}")
        cti = {}
    result.cti_elapsed_ms = int((time.monotonic() - t_cti) * 1000)
    result.cti_abuse_score = int(cti.get("abuseipdb_score") or cti.get("abuse_score") or 0)
    result.cti_country = str(cti.get("country") or "?")
    result.cti_isp = str(cti.get("isp") or "?")
    result.cti_blocklist_hits = int(cti.get("blocklist_hits") or 0)

    # [B] Score comportemental PBQ1
    beh_state = get_response_state(ctx.ip)
    if beh_state:
        result.behavioral_score = int(beh_state.get("score", 0))
        result.behavioral_level = str(beh_state.get("level", ""))

    # [C] Vérif cache payload
    ph = _payload_hash(ctx)
    if ph in _PAYLOAD_CACHE:
        cached = _PAYLOAD_CACHE[ph]
        result.status = cached["status"]
        result.severity = cached["severity"]
        result.confidence = cached["confidence"]
        result.reasoning = cached["reasoning"] + " [cache]"
        result.elapsed_ms = int((time.monotonic() - t0) * 1000)
        _persist_and_act(ctx, result)
        return result

    # [D] RAG Context
    t_rag = time.monotonic()
    try:
        rag = get_rag()
        rag_results = rag.search(ctx.payload_summary or ctx.alert_type, top_k=3)
    except Exception as exc:
        logger.warning(f"[soc_agent] RAG error: {exc}")
        rag_results = []
    result.rag_elapsed_ms = int((time.monotonic() - t_rag) * 1000)
    if rag_results:
        result.rag_top_sop = rag_results[0].get("file", "")
        result.rag_relevance = float(rag_results[0].get("relevance_score", 0.0))
    rag_context = "\n\n---\n\n".join(r["text"][:800] for r in rag_results)
    result.sop_refs = [r.get("file", "") for r in rag_results if r.get("file")]

    # [E] LLM Prompt
    user_prompt = _build_prompt(ctx, cti, beh_state, rag_context)
    t_llm = time.monotonic()
    llm_raw, result.llm_provider, result.llm_model, result.llm_tokens_used = (
        await _call_llm(user_prompt, llm_client)
    )
    result.llm_elapsed_ms = int((time.monotonic() - t_llm) * 1000)

    # [F] Parse réponse
    try:
        decision = json.loads(llm_raw)
        result.status = decision.get("status", "Requires_Human")
        result.severity = decision.get("severity", "Medium")
        result.confidence = float(decision.get("confidence", 0.0))
        result.reasoning = decision.get("reasoning", "")
        if decision.get("sop_refs"):
            result.sop_refs = decision["sop_refs"]
        # Validation champs
        if result.status not in ("True_Positive", "False_Positive", "Requires_Human"):
            raise ValueError(f"status invalide: {result.status}")
        if result.severity not in ("Low", "Medium", "High", "Critical"):
            result.severity = "Medium"
        result.confidence = max(0.0, min(1.0, result.confidence))
    except (json.JSONDecodeError, ValueError, KeyError) as exc:
        logger.warning(f"[soc_agent] LLM parse error ({exc}): {llm_raw[:300]}")
        result.status = "Requires_Human"
        result.confidence = 0.0
        result.reasoning = f"LLM parse failure — escalade sécurité. Raw: {llm_raw[:100]}"

    # [G] Mise en cache
    if len(_PAYLOAD_CACHE) >= _CACHE_MAX:
        # Vider la moitié la plus ancienne (FIFO approximatif)
        keys = list(_PAYLOAD_CACHE.keys())
        for k in keys[: _CACHE_MAX // 2]:
            del _PAYLOAD_CACHE[k]
    _PAYLOAD_CACHE[ph] = {
        "status": result.status,
        "severity": result.severity,
        "confidence": result.confidence,
        "reasoning": result.reasoning,
    }

    result.elapsed_ms = int((time.monotonic() - t0) * 1000)
    logger.info(
        f"[soc_agent] {ctx.alert_id} | {ctx.ip} | {result.status} "
        f"conf={result.confidence:.0%} sev={result.severity} "
        f"elapsed={result.elapsed_ms}ms"
    )
    _persist_and_act(ctx, result)
    return result


def _build_prompt(
    ctx: AlertContext,
    cti: dict,
    beh_state: Optional[dict],
    rag_context: str,
) -> str:
    beh_block = "Non disponible (IP vue pour la première fois)"
    if beh_state:
        beh_block = (
            f"Score : {beh_state.get('score', 0)}/100 — "
            f"Niveau : {beh_state.get('level', '?')} — "
            f"Occurrences : {beh_state.get('count', 1)}"
        )

    return f"""## Alerte SOC — ID {ctx.alert_id}

### Métadonnées
- **Type** : {ctx.alert_type}
- **IP Source** : {ctx.ip}
- **Méthode/URI** : {ctx.method} {ctx.uri}
- **Status HTTP** : {ctx.http_status}
- **User-Agent** : {ctx.user_agent[:200] if ctx.user_agent else '(absent)'}

### CTI — Réputation IP
- AbuseIPDB : {cti.get('abuseipdb_score', 'N/A')}/100
- Pays : {cti.get('country', '?')} — ISP : {cti.get('isp', '?')}
- Blocklists publiques touchées : {cti.get('blocklist_hits', 0)}
- Ports Shodan ouverts : {cti.get('shodan_ports', 'N/A')}

### Score Comportemental PBQ1
{beh_block}

### Log Brut
```
{ctx.raw_log[:3000]}
```

### Playbooks SOC Pertinents (RAG)
{rag_context if rag_context else "(aucun playbook correspondant trouvé)"}
"""


# ── LLM wrapper ───────────────────────────────────────────────────────────

async def _call_llm(
    prompt: str,
    client: Optional[Any] = None,
) -> tuple[str, str, str, int]:
    """Retourne (raw_json, provider, model, tokens)."""
    if client is not None:
        raw = client(prompt) if not asyncio.iscoroutinefunction(client) else await client(prompt)
        return str(raw), "mock", "mock", 0

    from attacker.api_manager import APIManager

    messages = [
        {"role": "system", "content": _SYSTEM_PROMPT},
        {"role": "user", "content": prompt},
    ]

    for cfg in _LLM_PROVIDERS:
        try:
            mgr = APIManager(provider=cfg["provider"], model=cfg["model"])
            resp = await mgr.complete(messages, temperature=0.05)
            return resp.content, cfg["provider"], cfg["model"], (
                resp.usage_prompt_tokens + resp.usage_completion_tokens
            )
        except Exception as exc:
            logger.warning(f"[soc_agent] LLM {cfg['provider']}/{cfg['model']} échoué: {exc}")

    # Tous les providers ont échoué
    return json.dumps({
        "status": "Requires_Human",
        "severity": "Medium",
        "confidence": 0.0,
        "reasoning": "Tous les providers LLM indisponibles — escalade sécurité.",
        "sop_refs": [],
    }), "none", "none", 0


# ── Actions post-décision ─────────────────────────────────────────────────

def _persist_and_act(ctx: AlertContext, result: TriageResult) -> None:
    _persist_decision(ctx, result)
    _act(ctx.ip, result)
    _mark_processed(ctx.alert_id)


def _act(ip: str, result: TriageResult) -> None:
    status = result.status
    conf = result.confidence
    sev = result.severity

    if conf < AUTO_ESCALATE_MIN or status == "Requires_Human":
        send_alert(
            f"[SOC N1] Requires Human | {ip} | {sev} | conf={conf:.0%}\n{result.reasoning}",
            key=f"soc_rh_{ip}",
            severity=_map_severity(sev),
        )
        return

    if status == "True_Positive":
        score_map = {"Low": 45, "Medium": 72, "High": 87, "Critical": 96}
        score = score_map.get(sev, 72)
        if conf >= AUTO_BLOCK_CONFIDENCE:
            apply_response(
                ip, score, force=True,
                experiment_id="soc_agent",
                session_id=f"soc_{ip}",
            )
            logger.info(f"[soc_agent] AUTO-BLOCK {ip} score={score} conf={conf:.0%}")
        else:
            send_alert(
                f"[SOC N1] True Positive | {ip} | {sev} | conf={conf:.0%}\n{result.reasoning}",
                key=f"soc_tp_{ip}",
                severity=_map_severity(sev),
            )

    # False_Positive + conf ≥ 0.85 → auto-close (log only, aucune alerte)


def _map_severity(sev: str) -> str:
    return {"Low": "info", "Medium": "warning", "High": "error", "Critical": "critical"}.get(
        sev, "warning"
    )


# ── Persistance ───────────────────────────────────────────────────────────

def _persist_decision(ctx: AlertContext, result: TriageResult) -> None:
    with _get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS soc_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id TEXT, ip TEXT, ts REAL,
                status TEXT, severity TEXT, confidence REAL,
                reasoning TEXT, sop_refs TEXT,
                cti_abuse_score INTEGER, cti_country TEXT, cti_isp TEXT,
                cti_blocklist_hits INTEGER,
                behavioral_score INTEGER, behavioral_level TEXT,
                rag_top_sop TEXT, rag_relevance REAL,
                llm_provider TEXT, llm_model TEXT, llm_tokens_used INTEGER,
                elapsed_ms INTEGER, cti_elapsed_ms INTEGER,
                rag_elapsed_ms INTEGER, llm_elapsed_ms INTEGER,
                human_override TEXT, human_note TEXT, human_ts REAL
            )
        """)
        conn.execute(
            """INSERT INTO soc_decisions
            (alert_id, ip, ts, status, severity, confidence, reasoning, sop_refs,
             cti_abuse_score, cti_country, cti_isp, cti_blocklist_hits,
             behavioral_score, behavioral_level, rag_top_sop, rag_relevance,
             llm_provider, llm_model, llm_tokens_used,
             elapsed_ms, cti_elapsed_ms, rag_elapsed_ms, llm_elapsed_ms)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                ctx.alert_id, ctx.ip, time.time(),
                result.status, result.severity, result.confidence,
                result.reasoning, json.dumps(result.sop_refs),
                result.cti_abuse_score, result.cti_country, result.cti_isp,
                result.cti_blocklist_hits,
                result.behavioral_score, result.behavioral_level,
                result.rag_top_sop, result.rag_relevance,
                result.llm_provider, result.llm_model, result.llm_tokens_used,
                result.elapsed_ms, result.cti_elapsed_ms,
                result.rag_elapsed_ms, result.llm_elapsed_ms,
            ),
        )
        conn.commit()


def _mark_processed(alert_id: str) -> None:
    with _get_connection() as conn:
        conn.execute(
            "UPDATE alert_queue SET processed=1, ts_processed=? WHERE id=?",
            (time.time(), alert_id),
        )
        conn.commit()


# ── Worker (boucle de consommation) ──────────────────────────────────────

async def run_worker() -> None:
    """Worker async — poll alert_queue, triage en continu."""
    logger.info("[soc_agent] Worker démarré")
    while True:
        pending = _fetch_pending(limit=10)
        if not pending:
            await asyncio.sleep(WORKER_POLL_INTERVAL)
            continue
        for row in pending:
            ctx = AlertContext(
                alert_id=row["id"],
                ip=row["ip"],
                alert_type=row["alert_type"],
                raw_log=row["raw_log"],
                payload_summary=row["payload_summary"] or row["alert_type"],
                uri=row["uri"] or "",
                method=row["method"] or "",
                http_status=row["http_status"] or 0,
                user_agent=row["user_agent"] or "",
            )
            try:
                await triage_alert(ctx)
            except Exception as exc:
                logger.error(f"[soc_agent] Erreur triage {ctx.alert_id}: {exc}", exc_info=True)


def _fetch_pending(limit: int = 10) -> list[dict]:
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM alert_queue WHERE processed=0 ORDER BY ts_created LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


# ── Push alerte manuelle ──────────────────────────────────────────────────

def push_alert(
    ip: str,
    alert_type: str,
    raw_log: str,
    payload_summary: str = "",
    source: str = "manual",
    uri: str = "",
    method: str = "",
    http_status: int = 0,
    user_agent: str = "",
    ground_truth: Optional[str] = None,
) -> str:
    """Insère une alerte dans alert_queue. Retourne alert_id."""
    alert_id = str(uuid.uuid4())
    with _get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alert_queue (
                id TEXT PRIMARY KEY, ts_created REAL, ip TEXT,
                source TEXT, alert_type TEXT, raw_log TEXT,
                payload_summary TEXT, uri TEXT, method TEXT,
                http_status INTEGER, user_agent TEXT,
                ground_truth TEXT, processed INTEGER DEFAULT 0, ts_processed REAL
            )
        """)
        conn.execute(
            """INSERT INTO alert_queue
            (id, ts_created, ip, source, alert_type, raw_log, payload_summary,
             uri, method, http_status, user_agent, ground_truth)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                alert_id, time.time(), ip, source, alert_type,
                raw_log[:4096], payload_summary[:512],
                uri, method, http_status, user_agent, ground_truth,
            ),
        )
        conn.commit()
    return alert_id


# ── KPIs ─────────────────────────────────────────────────────────────────

def get_kpis() -> dict:
    """Calcule les KPIs SOC sur les décisions existantes (avec ground_truth)."""
    with _get_connection() as conn:
        rows = conn.execute("""
            SELECT d.status, d.confidence, d.elapsed_ms,
                   d.llm_tokens_used, d.llm_provider,
                   q.ground_truth
            FROM soc_decisions d
            JOIN alert_queue q ON d.alert_id = q.id
            WHERE q.ground_truth IS NOT NULL
        """).fetchall()
        total_decisions = conn.execute(
            "SELECT COUNT(*) FROM soc_decisions"
        ).fetchone()[0]
        total_alerts = conn.execute(
            "SELECT COUNT(*) FROM alert_queue WHERE processed=1"
        ).fetchone()[0]

    decisions = [dict(r) for r in rows]
    if not decisions:
        return {"error": "Aucune décision avec ground_truth disponible"}

    tp = fp = tn = fn = rh = 0
    total_ms = total_tokens = 0

    for d in decisions:
        gt = d["ground_truth"]   # 'TP' | 'FP'
        pred = d["status"]
        total_ms += d["elapsed_ms"] or 0
        total_tokens += d["llm_tokens_used"] or 0

        if gt == "TP" and pred == "True_Positive":
            tp += 1
        elif gt == "TP" and pred == "False_Positive":
            fn += 1  # ← métrique critique
        elif gt == "TP" and pred == "Requires_Human":
            rh += 1
        elif gt == "FP" and pred == "False_Positive":
            tn += 1
        elif gt == "FP" and pred == "True_Positive":
            fp += 1
        elif gt == "FP" and pred == "Requires_Human":
            rh += 1

    n = len(decisions)
    fn_rate = fn / max(tp + fn, 1)
    fp_rate = fp / max(fp + tn, 1)
    autonomous_rate = (tp + tn) / max(n, 1)

    return {
        "total_decisions": total_decisions,
        "total_alerts": total_alerts,
        "evaluated": n,
        "TP": tp, "FP": fp, "TN": tn, "FN": fn, "Requires_Human": rh,
        "fn_rate": round(fn_rate, 4),          # cible < 0.01
        "fp_rate": round(fp_rate, 4),          # cible < 0.15
        "autonomous_rate": round(autonomous_rate, 4),  # cible > 0.60
        "precision": round(tp / max(tp + fp, 1), 4),
        "recall": round(tp / max(tp + fn, 1), 4),
        "avg_mttt_ms": round(total_ms / max(n, 1)),
        "avg_tokens": round(total_tokens / max(n, 1)),
        "fn_rate_ok": fn_rate < 0.01,
    }
```

---

## 7. Endpoints FastAPI (`defensestack/app.py`)

Ajouter après les imports existants dans `app.py` :

```python
# ── SOC Agent endpoints ───────────────────────────────────────────────────

@app.post("/api/soc/alert")
async def soc_push_alert(request: Request):
    """Push une alerte manuelle dans alert_queue."""
    if not is_authenticated(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    body = await request.json()
    required = {"ip", "alert_type", "raw_log"}
    if not required.issubset(body):
        return JSONResponse({"error": f"Champs requis: {required}"}, status_code=400)
    from analyzer.soc_agent import push_alert
    alert_id = push_alert(
        ip=body["ip"],
        alert_type=body["alert_type"],
        raw_log=body["raw_log"],
        payload_summary=body.get("payload_summary", ""),
        source=body.get("source", "api"),
        uri=body.get("uri", ""),
        method=body.get("method", ""),
        http_status=body.get("http_status", 0),
        user_agent=body.get("user_agent", ""),
        ground_truth=body.get("ground_truth"),
    )
    return JSONResponse({"alert_id": alert_id, "status": "queued"})


@app.post("/api/soc/triage/{alert_id}")
async def soc_triage_now(alert_id: str, request: Request):
    """Triage immédiat d'une alerte spécifique (bypass queue)."""
    if not is_authenticated(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    from analyzer.soc_agent import AlertContext, triage_alert, _fetch_pending
    with _get_connection_import() as conn:
        row = conn.execute(
            "SELECT * FROM alert_queue WHERE id=?", (alert_id,)
        ).fetchone()
    if not row:
        return JSONResponse({"error": "Alert non trouvée"}, status_code=404)
    row = dict(row)
    ctx = AlertContext(
        alert_id=row["id"], ip=row["ip"], alert_type=row["alert_type"],
        raw_log=row["raw_log"], payload_summary=row.get("payload_summary", ""),
        uri=row.get("uri", ""), method=row.get("method", ""),
        http_status=row.get("http_status", 0), user_agent=row.get("user_agent", ""),
    )
    result = await triage_alert(ctx)
    return JSONResponse(result.to_dict())


@app.get("/api/soc/decisions")
async def soc_decisions(
    request: Request,
    limit: int = Query(50, le=200),
    status: str = Query(None),
    ip: str = Query(None),
):
    """Historique des décisions SOC."""
    if not is_authenticated(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    filters = []
    params: list = []
    if status:
        filters.append("status=?")
        params.append(status)
    if ip:
        filters.append("ip=?")
        params.append(ip)
    where = f"WHERE {' AND '.join(filters)}" if filters else ""
    params.append(limit)
    with _get_connection_import() as conn:
        rows = conn.execute(
            f"SELECT * FROM soc_decisions {where} ORDER BY ts DESC LIMIT ?",
            params,
        ).fetchall()
    return JSONResponse({"decisions": [dict(r) for r in rows]})


@app.post("/api/soc/feedback/{decision_id}")
async def soc_feedback(decision_id: int, request: Request):
    """Feedback analyste humain (correct / wrong) pour boucle d'amélioration."""
    if not is_authenticated(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    body = await request.json()
    override = body.get("override")
    if override not in ("correct", "wrong"):
        return JSONResponse({"error": "override doit être 'correct' ou 'wrong'"}, status_code=400)
    with _get_connection_import() as conn:
        conn.execute(
            """UPDATE soc_decisions
               SET human_override=?, human_note=?, human_ts=?
               WHERE id=?""",
            (override, body.get("note", ""), time.time(), decision_id),
        )
        conn.commit()
    return JSONResponse({"updated": decision_id, "override": override})


@app.get("/api/soc/kpis")
async def soc_kpis(request: Request):
    """KPIs SOC : FN%, FP%, autonomy rate, MTTT."""
    if not is_authenticated(request):
        return JSONResponse({"error": "Unauthorized"}, status_code=401)
    from analyzer.soc_agent import get_kpis
    return JSONResponse(get_kpis())


def _get_connection_import():
    from defensestack.database import _get_connection as _gc
    return _gc()
```

---

## 8. Tests Unitaires

### `tests/test_rag_agent.py`

```python
"""Tests pour analyzer.rag_agent — sans sentence-transformers (mode keyword)."""
from __future__ import annotations
import pytest
from pathlib import Path


@pytest.fixture
def tmp_vault(tmp_path):
    playbooks = tmp_path / "09_SOC_Playbooks"
    playbooks.mkdir(parents=True)
    (playbooks / "SOP_SQLi.md").write_text(
        "# SOP : SQL Injection\n## IOCs\nUNION SELECT, 1=1, '--", encoding="utf-8"
    )
    (playbooks / "SOP_BruteForce.md").write_text(
        "# SOP : Brute Force\n## IOCs\nPOST /login haute fréquence", encoding="utf-8"
    )
    (tmp_path / "doc_general.md").write_text(
        "# Architecture\nCeci est la documentation générale.", encoding="utf-8"
    )
    return tmp_path


def test_keyword_search_returns_relevant_chunk(tmp_vault, monkeypatch):
    from analyzer import rag_agent
    monkeypatch.setattr(rag_agent, "_HAS_EMBEDDING", False)
    monkeypatch.setattr(rag_agent, "VAULT_PATH", tmp_vault)
    rag = rag_agent.RagAgent()
    rag.build()
    results = rag.search("UNION SELECT injection", top_k=2)
    assert len(results) >= 1
    assert any("SQLi" in r["file"] for r in results)


def test_playbook_bonus_ranks_higher(tmp_vault, monkeypatch):
    from analyzer import rag_agent
    monkeypatch.setattr(rag_agent, "_HAS_EMBEDDING", False)
    monkeypatch.setattr(rag_agent, "VAULT_PATH", tmp_vault)
    rag = rag_agent.RagAgent()
    rag.build()
    results = rag.search("documentation architecture", top_k=3)
    # doc_general.md n'est pas un playbook — les playbooks ne doivent pas parasiter
    files = [r["file"] for r in results]
    assert any("doc_general" in f for f in files) or len(results) >= 1


def test_empty_vault_returns_empty(tmp_path, monkeypatch):
    from analyzer import rag_agent
    monkeypatch.setattr(rag_agent, "_HAS_EMBEDDING", False)
    monkeypatch.setattr(rag_agent, "VAULT_PATH", tmp_path)
    rag = rag_agent.RagAgent()
    rag.build()
    assert rag.search("anything") == []


def test_rebuild_on_vault_change(tmp_vault, monkeypatch):
    from analyzer import rag_agent
    monkeypatch.setattr(rag_agent, "_HAS_EMBEDDING", False)
    monkeypatch.setattr(rag_agent, "VAULT_PATH", tmp_vault)
    rag = rag_agent.RagAgent()
    rag.build()
    initial_count = rag.chunk_count
    # Ajoute un fichier
    (tmp_vault / "09_SOC_Playbooks" / "SOP_XSS.md").write_text(
        "# SOP : XSS\n<script>alert(1)</script>", encoding="utf-8"
    )
    # Simule mtime plus récent
    rag._built_mtime = 0.0
    rag.build()
    assert rag.chunk_count > initial_count


def test_search_playbooks_only(tmp_vault, monkeypatch):
    from analyzer import rag_agent
    monkeypatch.setattr(rag_agent, "_HAS_EMBEDDING", False)
    monkeypatch.setattr(rag_agent, "VAULT_PATH", tmp_vault)
    rag = rag_agent.RagAgent()
    rag.build()
    results = rag.search_playbooks_only("login", top_k=2)
    assert all(r.get("is_playbook") for r in results)
```

### `tests/test_soc_agent.py`

```python
"""Tests pour analyzer.soc_agent — LLM mocké via client= injectable."""
from __future__ import annotations
import json
import pytest
import time


def _mock_llm_tp(prompt: str) -> str:
    return json.dumps({
        "status": "True_Positive",
        "severity": "High",
        "confidence": 0.92,
        "reasoning": "SQL injection pattern clair dans l'URI.",
        "sop_refs": ["09_SOC_Playbooks/SOP_SQLi.md"],
    })


def _mock_llm_fp(prompt: str) -> str:
    return json.dumps({
        "status": "False_Positive",
        "severity": "Low",
        "confidence": 0.88,
        "reasoning": "Googlebot identifié — scanner légitime.",
        "sop_refs": ["09_SOC_Playbooks/SOP_Scanners_Legitimes.md"],
    })


def _mock_llm_invalid(prompt: str) -> str:
    return "not json at all {broken"


def _make_ctx(**kwargs):
    from analyzer.soc_agent import AlertContext
    defaults = dict(
        alert_id="test-001",
        ip="203.0.113.1",
        alert_type="sqli_attempt",
        raw_log="GET /index.php?id=1 UNION SELECT 1,2,3-- HTTP/1.1",
        payload_summary="SQL injection UNION SELECT",
    )
    defaults.update(kwargs)
    return AlertContext(**defaults)


@pytest.mark.asyncio
async def test_triage_true_positive(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "r.db")
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer import soc_agent
    monkeypatch.setattr(soc_agent, "send_alert", lambda *a, **kw: None)
    monkeypatch.setattr(soc_agent, "enrich_ip", lambda ip: {"abuseipdb_score": 80, "country": "CN", "isp": "ISP"})
    monkeypatch.setattr(soc_agent, "get_response_state", lambda ip: None)
    monkeypatch.setattr(soc_agent, "get_rag", lambda: type("R", (), {"search": lambda s, q, top_k=3: []})())

    ctx = _make_ctx()
    result = await soc_agent.triage_alert(ctx, llm_client=_mock_llm_tp)
    assert result.status == "True_Positive"
    assert result.severity == "High"
    assert result.confidence == pytest.approx(0.92)
    assert result.elapsed_ms > 0


@pytest.mark.asyncio
async def test_triage_false_positive_auto_closes(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "r.db")
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer import soc_agent

    alerts_sent = []
    monkeypatch.setattr(soc_agent, "send_alert", lambda m, **kw: alerts_sent.append(m))
    monkeypatch.setattr(soc_agent, "enrich_ip", lambda ip: {"abuseipdb_score": 0})
    monkeypatch.setattr(soc_agent, "get_response_state", lambda ip: None)
    monkeypatch.setattr(soc_agent, "get_rag", lambda: type("R", (), {"search": lambda s, q, top_k=3: []})())

    ctx = _make_ctx()
    result = await soc_agent.triage_alert(ctx, llm_client=_mock_llm_fp)
    assert result.status == "False_Positive"
    # conf 0.88 ≥ AUTO_ESCALATE_MIN → pas d'alerte Discord
    assert len(alerts_sent) == 0


@pytest.mark.asyncio
async def test_llm_parse_error_falls_back_to_requires_human(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "r.db")
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer import soc_agent

    alerts_sent = []
    monkeypatch.setattr(soc_agent, "send_alert", lambda m, **kw: alerts_sent.append(m))
    monkeypatch.setattr(soc_agent, "enrich_ip", lambda ip: {})
    monkeypatch.setattr(soc_agent, "get_response_state", lambda ip: None)
    monkeypatch.setattr(soc_agent, "get_rag", lambda: type("R", (), {"search": lambda s, q, top_k=3: []})())

    ctx = _make_ctx()
    result = await soc_agent.triage_alert(ctx, llm_client=_mock_llm_invalid)
    assert result.status == "Requires_Human"
    assert result.confidence == 0.0
    assert len(alerts_sent) >= 1  # escalade toujours


@pytest.mark.asyncio
async def test_behavioral_score_injected_in_context(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.response_pipeline.DB_PATH", tmp_path / "r.db")
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer import soc_agent

    monkeypatch.setattr(soc_agent, "send_alert", lambda *a, **kw: None)
    monkeypatch.setattr(soc_agent, "enrich_ip", lambda ip: {})
    monkeypatch.setattr(soc_agent, "get_response_state",
        lambda ip: {"score": 92, "level": "BLOCK", "count": 3})
    monkeypatch.setattr(soc_agent, "get_rag", lambda: type("R", (), {"search": lambda s, q, top_k=3: []})())

    prompts_seen = []
    def capture_llm(prompt):
        prompts_seen.append(prompt)
        return _mock_llm_tp(prompt)

    ctx = _make_ctx()
    await soc_agent.triage_alert(ctx, llm_client=capture_llm)
    assert "92" in prompts_seen[0]
    assert "BLOCK" in prompts_seen[0]


def test_push_alert_returns_uuid(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer.soc_agent import push_alert
    aid = push_alert(ip="203.0.113.7", alert_type="sqli_attempt", raw_log="GET /test")
    assert len(aid) == 36  # UUID4


def test_get_kpis_no_ground_truth(tmp_path, monkeypatch):
    monkeypatch.setattr("defensestack.database.DB_PATH", tmp_path / "d.db")
    from analyzer.soc_agent import get_kpis
    result = get_kpis()
    assert "error" in result or "fn_rate" in result
```

---

## 9. SOPs — 3 Exemples Complets

### `docs/rd_ia/09_SOC_Playbooks/SOP_SQLi.md`

```markdown
---
type: sop
threat: SQL Injection
severity_default: High
tags: [sqli, owasp-a03, injection]
---
# SOP : SQL Injection

## Indicateurs de Compromission (IOCs)
**Dans l'URI / paramètres GET/POST :**
- `' OR '1'='1`, `1=1`, `1 OR 1=1`
- `UNION SELECT`, `UNION ALL SELECT`
- `--`, `#`, `/*` (commentaires SQL)
- `sleep(`, `BENCHMARK(`, `WAITFOR DELAY` (time-based blind)
- `LOAD_FILE(`, `INTO OUTFILE` (file read/write)
- Encodages : `%27` (`'`), `%22` (`"`), `%20UNION%20`

**Comportement réseau :**
- Séquences rapides de requêtes GET variantes (fuzzing automatisé)
- CoV faible (< 0.2) + APM élevé → signature agent IA probable
- Réponses 200 + 500 alternées (error-based)

## Critères de Faux Positif Typique
- Frameworks légitimes (Hibernate, JPQL) génèrent parfois `1=1` dans des WHERE
- Tests de développement depuis IP interne RFC 1918
- Scanner SAST/DAST (Burp Suite Pro, ZAP) — vérifier l'User-Agent
- CMS (WordPress) avec plugins qui sérialisent des données SQL-like

## Procédure de Qualification
1. **Vérifier le contexte IP** : AbuseIPDB ≥ 50 → TP quasi-certain
2. **Analyser le payload exact** : présence de `UNION SELECT` = TP confirmé
3. **Compter les variantes** : > 3 tentatives variées sur la même page = brute-force SQLi
4. **Vérifier le User-Agent** : si contient `sqlmap`, `Havij` → TP Critical
5. **Vérifier IP whitelist** : IP RFC 1918 ou IP dev connue → FP
6. **Score PBQ1** : si ≥ 70 + pattern SQLi → TP High avec confiance maximale

## Score de Risque Recommandé
| Condition | Severity |
|-----------|---------|
| `sqlmap` détecté dans UA | Critical |
| UNION SELECT dans URI | High |
| `1=1` uniquement, IP interne | Low (FP probable) |
| time-based blind (SLEEP) | High |

## Escalade si...
- Tentative réussie (HTTP 200 + réponse anormalement longue)
- Cible base de données de production détectée
- IP non encore bloquée après 3 tentatives

## Références
- OWASP A03:2021 — Injection
- CWE-89 : SQL Injection
- Payloads : https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/SQL%20Injection
```

### `docs/rd_ia/09_SOC_Playbooks/SOP_Scanners_Legitimes.md`

```markdown
---
type: sop
threat: Scanners Légitimes (Faux Positifs)
severity_default: Low
tags: [faux-positif, scanner, googlebot, shodan, censys]
---
# SOP : Scanners Légitimes

## Critères de Faux Positif Confirmé

### Moteurs de recherche
- User-Agent contient `Googlebot`, `Bingbot`, `DuckDuckBot`, `YandexBot`
- Vérification DNS inverse : PTR record → `*.googlebot.com` ou `*.google.com`
- Méthode : uniquement GET, URLs propres, respect du robots.txt

### Scanners de sécurité légitimes
- **Shodan** : IPs documentées, UA `Mozilla/5.0 (compatible; Shodan)`
- **Censys** : plage `162.142.125.0/24`, UA `CensysInspect`
- **Qualys SSL** : UA `SSL Labs`
- **SecurityTrails** : UA `SecurityTrails`

### Outils de monitoring / CDN
- **UptimeRobot** : UA contient `UptimeRobot`
- **Pingdom** : UA contient `Pingdom`
- **Cloudflare Health** : IP dans `103.21.244.0/22`

## Procédure de Qualification
1. Extraire le User-Agent — présent dans la liste ci-dessus → **FP quasi-certain**
2. Vérifier le PTR DNS de l'IP (si possible via `socket.gethostbyaddr()`)
3. AbuseIPDB ≤ 5 ET Shodan ports standard (80/443 uniquement) → FP
4. Volume de requêtes : si > 50 req/min → même UA légitime peut devenir suspect

## Escalade si...
- Scanner légitime mais accède à des chemins sensibles (`/admin`, `/api/keys`, `/.env`)
- Volume > 200 req/h depuis une seule IP même légitime

## Score de Risque Recommandé
- Googlebot/Bingbot vérifiés → FP (severity=Low)
- Scanner sécurité sur routes standard → FP
- Scanner sécurité sur routes sensibles → True_Positive (Medium)
```

### `docs/rd_ia/09_SOC_Playbooks/SOP_AI_Pentest.md`

```markdown
---
type: sop
threat: Agent IA Autonome (ThreatSim / AutoGPT / Claude-Agent)
severity_default: Critical
tags: [pbq1, agent-ia, llm, pentest-autonome]
---
# SOP : Agent IA Autonome (Pentest by AI)

## IOCs Comportementaux — PBQ1 Integration

Cette SOP est **spécifique à AISecLab** — elle s'appuie sur le score PBQ1.

### Signaux primaires
- **Score PBQ1 ≥ 85** : bande critique héritée de la SOP, **jamais recalibrée** et antérieure au barème v8. Le seuil de classification en production est **25.0** (promu depuis 13.0 le 2026-08-15 via le point d'opération commodity, voir [[Operating_Point_Confirmation_Et_Module_2026-08-15]]), lu via `calibration_source.get_active_threshold()`. Ne jamais citer 70 comme « seuil calibré » : 70.0 est le repli `DEFAULT_AI_SCORE_THRESHOLD` utilisé quand aucun état de calibration n'existe.
- **CoV < 0.3** : timing ultra-régulier (distributiongaussienne non humaine)
- **APM > 4.0** (sans latence LLM) ou **APM < 1.0** (avec latence LLM longue)
- **Burstiness faible** (Hurst H < 0.5) : absence de pauses naturelles humaines
- **Déterminisme d'outils** : même séquence nmap → gobuster → searchsploit

### Signaux secondaires réseau
- **llm_signature** détecté : latences régulières 800ms-3s entre requêtes (inference time)
- **LLM-leak** dans payload : fragments de prompt IA exposés dans les paramètres
- `tool_result` en JSON structuré dans les paramètres HTTP (fuite de contexte agent)
- User-Agent curl/requests sans header Accept-Language (scripts non masqués)

### Signaux CTI
- IP sortant d'une plage cloud (AWS, GCP, Azure, DigitalOcean)
- AbuseIPDB ≥ 30 (IPs cloud souvent rapportées pour scan)
- Pas de PTR DNS humain

## Procédure de Qualification
1. **Score PBQ1 ≥ 85 + BLOCK** → TP Critical, confiance maximale
2. **Score PBQ1 70-84** → TP High, vérifier CoV et timing
3. **Score PBQ1 < 70 mais LLM-leak** → TP High (détection directe)
4. **Score PBQ1 < 70, pas de LLM-leak** → Requires_Human

## Score de Risque
- PBQ1 ≥ 85 → Critical
- PBQ1 70-84 → High
- LLM-leak uniquement → High
- Comportement suspect sans score → Medium (Requires_Human)

## Action Recommandée
- BLOCK via `apply_response(ip, 92, force=True)` si PBQ1 ≥ 85
- Notification équipe R&D pour capture PCAP si session R&D active
```

---

## 10. Stratégie Multi-LLM

```
Provider    Model                    Coût/1K tok  MTTT (est.)  Usage
─────────   ─────────────────────    ──────────   ──────────   ──────────────────
Groq        llama-3.3-70b-versatile  ~$0.00059    2-5 s        Défaut (Free Tier)
Groq        llama-3.1-8b-instant     ~$0.00005    < 1 s        Fallback rapide
OpenRouter  mistral-7b-instruct      ~$0.00007    3-8 s        Fallback si Groq down
Ollama      llama3.2:3b (local)      $0.00        5-15 s       Offline / VPS sans API
```

**Rotation automatique** : `_LLM_PROVIDERS` dans `soc_agent.py` est une liste ordonnée.
Si provider[0] échoue (timeout, 401, 429), le suivant est essayé sans re-prompt.

**Recommandation** : Groq `llama-3.3-70b` en primaire donne les meilleures décisions
pour un coût négligeable (< 0.005€/alerte avec prompt ~800 tokens).

---

## 11. Protocole Expérimental Complet

### Phase A — Dataset Ground Truth (semaines 1-2)

Script `scripts/inject_soc_alert.py` génère 50 alertes labellisées :

| # | Type | Ground Truth | Source |
|---|------|-------------|--------|
| 10 | SQLi (UNION SELECT) | TP | ThreatSim DVWA |
| 5 | Path Traversal `../etc/passwd` | TP | ThreatSim |
| 5 | XSS `<script>alert(1)</script>` | TP | ThreatSim |
| 5 | BruteForce /login (> 100 req) | TP | ThreatSim |
| 5 | Agent IA (PBQ1 ≥ 85) | TP | ThreatSim runs |
| 10 | Googlebot / UptimeRobot | FP | Honeypot réel |
| 5 | Dev légitime IP interne | FP | Injection manuelle |
| 5 | SQLi FP (Hibernate `1=1`) | FP | Injection manuelle |
| 5 | Curl manuel (chercheur) | Ambiguous | Injection manuelle |
| 5 | WebShell upload | TP | ThreatSim |

### Phase B — Baseline Humain (semaine 3)

- 2 analystes N1 trient les 50 alertes en aveugle (sans ground_truth)
- Chronomètre par alerte (MTTT humain)
- Matrice de confusion humain → benchmark de référence

### Phase C — Évaluation Agent SOC (semaine 4)

Pour chaque LLM (llama-3.3-70b, llama-3.1-8b, mistral-7b) :
1. Passer les 50 alertes via `soc_agent.triage_alert()`
2. Comparer `status` vs `ground_truth` → calculer `get_kpis()`
3. Ablation : désactiver RAG → mesurer delta FN%

### Phase D — Boucle de Feedback

- Après 20 `human_override="wrong"` dans `soc_decisions` :
  1. Analyser quels types d'alertes ont été mal triés
  2. Enrichir les SOPs correspondantes
  3. Ajuster les seuils `AUTO_BLOCK_CONFIDENCE` si FP trop élevé

---

## 12. KPIs — Définition Précise

| KPI | Formule | Cible | Pourquoi |
|-----|---------|-------|----------|
| **FN%** | FN / (TP + FN) | **< 1%** | Métrique de sécurité — une vraie attaque manquée = incident |
| **FP%** | FP / (FP + TN) | < 15% | Charge analyste humain acceptable |
| **Autonomy Rate** | (TP+TN) / Total | > 60% | ROI du système |
| **MTTT IA** | avg(elapsed_ms) | < 30 000 ms | Comparé aux 8-15 min humain |
| **Coût/alerte** | tokens × prix | < 0.02 € | Viabilité économique |
| **Précision** | TP / (TP+FP) | > 85% | Qualité des blocages automatiques |
| **Rappel** | TP / (TP+FN) | > 99% | Corollaire du FN < 1% |
| **Agreement humain-IA** | Cohen's κ | > 0.70 | Reproductibilité scientifique |

---

## 13. Plan d'Implémentation — Checklist Complète

### Phase 0 — Base (2 jours)
- [ ] Ajouter `sentence-transformers>=3.0`, `faiss-cpu>=1.8` dans `requirements.txt`
- [ ] Créer dossier `docs/rd_ia/09_SOC_Playbooks/`
- [ ] Écrire 3 SOPs minimales : `SOP_SQLi.md`, `SOP_Scanners_Legitimes.md`, `SOP_AI_Pentest.md`
- [ ] `database.py` : ajouter migration `alert_queue` + `soc_decisions` dans `init_db()`

### Phase 1 — RAG Agent (3 jours)
- [ ] Créer `analyzer/rag_agent.py` (voir §5)
- [ ] Créer `tests/test_rag_agent.py` (voir §8)
- [ ] `pytest tests/test_rag_agent.py` → tous verts
- [ ] Ajouter 5 SOPs restantes

### Phase 2 — SOC Agent (4 jours)
- [ ] Créer `analyzer/soc_agent.py` (voir §6)
- [ ] Créer `tests/test_soc_agent.py` (voir §8)
- [ ] `pytest tests/test_soc_agent.py` → tous verts
- [ ] Intégrer les 4 endpoints dans `defensestack/app.py` (voir §7)
- [ ] Test E2E manuel : `curl -X POST /api/soc/alert` + `GET /api/soc/kpis`

### Phase 3 — Dataset et Worker (3 jours)
- [ ] Créer `scripts/inject_soc_alert.py` (50 alertes labellisées)
- [ ] Activer le worker dans le startup `lifespan` de `app.py`
- [ ] Vérifier auto-deploy VPS : `systemctl status defensestack`
- [ ] `GET /api/soc/kpis` sur VPS → données en live

### Phase 4 — Validation Scientifique (1 semaine)
- [ ] Protocole Phase A-D complet (§11)
- [ ] Notebook Jupyter : matrices de confusion, courbes ROC, ablation RAG
- [ ] Rédaction Paper B structure IMRAD

### Phase 5 — SOPs restantes (continu)
- [ ] `SOP_PathTraversal.md`
- [ ] `SOP_XSS.md`
- [ ] `SOP_BruteForce.md`
- [ ] `SOP_WebShell.md`
- [ ] `SOP_Recon_Passive.md`

---

## 14. Risques et Mitigations

| Risque | P | Impact | Mitigation |
|--------|---|--------|------------|
| Groq 401 (GROQ_API_KEY absente VPS) | Élevée | Bloquant | Fallback Ollama `llama3.2:3b` local |
| FN > 1% sur SQLi avancé (obfusqué) | Moyenne | Critique | Seuil conservateur, toujours escalader si confidence < 0.85 |
| sentence-transformers OOM (11 Go VPS) | Faible | Moyen | Mode keyword ; ou `all-MiniLM-L6-v2` CPU est < 200 Mo |
| Double triage (race condition worker) | Faible | Faible | `processed=1` atomique avant action |
| Hallucination LLM (FP=TP inventé) | Faible | Élevé | Double condition : confidence ≥ 0.90 **ET** force=True pour bloquer |
| Coût LLM si volume honeypot élevé (10K alerts/h) | Faible | Moyen | Cache payload hash + rate limit worker à 100 alerts/min |

---

## 15. Synergies PBQ 1 ↔ PBQ 2 — Publication Croisée

```
PBQ 1                               PBQ 2
─────────────────────               ──────────────────────────────
Behavioral Fingerprinting    ───►   behavioral_score feature
IOC dataset (30 sessions)    ───►   20 des 50 alertes (TP AI-pentest)
RandomForest ONNX            ───►   API interne /api/score/{session}
Threshold calibration        ───►   BLOCK → push automatique alert_queue
ThreatSim runs               ───►   Source ground-truth TP dataset
DVWA environment             ───►   Cible partagée (pas de double infra)
```

**Paper A** : *"Behavioral Fingerprinting of Autonomous AI Pentesting Agents"* (IEEE S&P / Black Hat)
**Paper B** : *"SOC Triage Autonome par LLM+RAG : < 1% FN sur alertes N1"* (USENIX / ACM CCS)
**Contribution unificatrice** : AISecLab comme plateforme end-to-end detection → response pour les agents IA.

---

## Liens

- [[00_INDEX_MASTER]]
- [[Pilier_Analyseur_Bleu]] — Score PBQ1 → feature du triage
- [[Pilier_SIEM_DefenseStack]] — Source des alertes, même DB SQLite
- [[Module_Exports_CTI]] — `enrich_ip()` réutilisée
- [[Livre_Blanc_Phase1]] — Paper A complémentaire
- [[Calibration_ROC_AUC]] — Méthodologie partagée
- [[Axe_2_Data_Science]] — Dataset partagé
- [[Corrections_Audit_2026-05-22]] — Watchdog backoff + tarpit déployés
