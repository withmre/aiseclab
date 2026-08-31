---
type: atomique
date: 2026-05-18
status: à_implémenter
id: RECH-MULTI-STEP-001
tags: [recherche, attaque, kill-chain, honeypot, comportement, ia]
parent: [[Index_Recherche]]
---

# Détection des Techniques Multi-Étapes et Chaînes d'Attaque

> **Objectif** : Faire évoluer AISecLab d'une détection d'IOCs individuels (MITRE ATT&CK technique par technique) vers une compréhension narrative des campagnes d'attaque — séquences, pivots, contexte environnemental et signatures comportementales multi-étapes.
>
> **Piliers liés** : [[Pilier_Analyseur_Bleu]] | [[Pilier_Honeypot]] | [[Pilier_SIEM_DefenseStack]] | [[Axe_2_Data_Science]] | [[Axe_3_Honeypot]]

---

## 1. Détection des Chaînes d'Attaque (Kill Chain)

### 1.1 Concept

La détection actuelle dans `cti_engine.py` mappe chaque événement isolé à une technique MITRE ATT&CK (T1110, T1190, T1046, etc.). Ce qui manque, c'est la capacité à reconnaître qu'une même IP exécute une **séquence de techniques formant une chaîne d'attaque complète** — c'est-à-dire un récit cohérent allant de la reconnaissance à l'exploitation.

### 1.2 Exemple de Chaîne Reconnue

```
T1595 (Active Scanning)
  → T1046 (Network Service Scanning)
    → T1087 (Account Discovery)
      → T1110 (Brute Force)
        → T1190 (Exploit Public-Facing App)
```

Cette séquence représente une campagne classique : scan actif → énumération des services → découverte de comptes → brute force → exploitation. La détection isolée de chaque technique ne révèle pas l'intention narrative sous-jacente.

### 1.3 Approche d'Implémentation : Machine à États Graphe

Chaque nœud = une technique MITRE. Chaque arc = une transition observée entre deux techniques consécutives pour une même IP dans une fenêtre temporelle glissante.

```python
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

# Chaînes de référence (sous-graphes connus)
_KNOWN_CHAINS: list[list[str]] = [
    ["T1595", "T1046", "T1087", "T1110", "T1190"],
    ["T1595", "T1592", "T1087", "T1110", "T1078"],
    ["T1046", "T1190", "T1505", "T1078"],
    ["T1595", "T1046", "T1213", "T1071"],
]

# Fenêtre de cohérence temporelle : 4 heures
_CHAIN_WINDOW_HOURS = 4


class AttackChainGraph:
    """Graphe orienté de transitions MITRE par IP, avec scoring de complétion."""

    def __init__(self):
        self._transitions: dict[str, dict[tuple[str, str], int]] = defaultdict(
            lambda: defaultdict(int)
        )
        self._technique_timeline: dict[str, list[tuple[datetime, str]]] = defaultdict(list)

    def add_event(self, ip: str, technique: str, ts: datetime) -> None:
        timeline = self._technique_timeline[ip]
        # Filtrer les événements hors fenêtre
        cutoff = ts - timedelta(hours=_CHAIN_WINDOW_HOURS)
        timeline[:] = [(t, tech) for t, tech in timeline if t >= cutoff]
        timeline.append((ts, technique))

        # Enregistrer la transition depuis la technique précédente
        if len(timeline) >= 2:
            prev = timeline[-2][1]
            self._transitions[ip][(prev, technique)] += 1

    def detect_chains(self, ip: str) -> list[dict[str, Any]]:
        """Retourne les chaînes complètes ou partielles détectées pour une IP."""
        timeline = self._technique_timeline.get(ip, [])
        if not timeline:
            return []

        techniques = [tech for _, tech in timeline]
        matches = []

        for chain in _KNOWN_CHAINS:
            score, matched = self._chain_match_score(techniques, chain)
            if score > 0.3:  # Seuil minimal de recouvrement
                matches.append({
                    "chain_id": "-".join(chain),
                    "completeness": round(score, 4),
                    "matched_steps": matched,
                    "total_steps": len(chain),
                    "missing_steps": [t for t in chain if t not in matched],
                })

        # Trier par complétion décroissante
        matches.sort(key=lambda x: x["completeness"], reverse=True)
        return matches

    @staticmethod
    def _chain_match_score(observed: list[str], chain: list[str]) -> tuple[float, list[str]]:
        """Score de recouvrement basé sur la sous-séquence commune la plus longue (LCS adapté)."""
        matched = []
        chain_idx = 0
        for tech in observed:
            if chain_idx < len(chain) and tech == chain[chain_idx]:
                matched.append(tech)
                chain_idx += 1
            elif tech in chain and tech not in matched:
                # Technique présente mais hors ordre — pénalité moindre
                matched.append(tech)
        score = len([m for m in matched if m in chain]) / len(chain)
        return score, matched
```

### 1.4 Scoring : Récompense des Chaînes Complètes, Pénalité des Techniques Isolées

| Situation | Score Chain | Impact sur Verdict Global |
|-----------|-------------|---------------------------|
| Chaîne complète détectée (score ≥ 0.9) | +25 | Forte élévation du score IA |
| Chaîne partielle (0.5 ≤ score < 0.9) | +12 | Élévation modérée |
| Techniques isolées sans transition | -5 | Pénalité : bruit ou scanner opportuniste |
| Transition inconnue (hors graphe) | 0 | Neutre — possible nouveau TTP |

Le scoring chain est **additif** au score comportemental existant (`external_ai_detector.py`) mais capé à +25 pour éviter qu'une chaîne ne domine totalement le verdict.

### 1.5 Intégration CTI

Le champ `attack_chain` est persisté dans `correlated_events` (voir §6 Roadmap) et exposé dans l'API `/api/cti/profile/{ip}` sous la clé `detected_chains`.

---

## 2. Déception Adaptative Sensibilisée à la Phase (Phase-Aware Adaptive Deception)

### 2.1 Concept

Le `honeypot/adaptive_engine.py` classifie actuellement les visiteurs (`human` / `ai` / `unknown`) et injecte un leurre SQLi statique. L'évolution proposée consiste à **adapter le piège en fonction de la phase PTES détectée** dans la session active, transformant le honeypot en une contre-mesure narrative dynamique.

Les 8 phases PTES définies dans `planner.py` sont : `recon` → `scan` → `enumeration` → `exploitation` → `post_exploitation` → `exfiltration` → `persistence` → `report`.

### 2.2 Pièges par Phase

#### Phase Reconnaissance (`recon`)

Indicateurs : requêtes sur `/robots.txt`, `/sitemap.xml`, `/openapi.json`, WHOIS, DNS.

Réponse adaptative : injecter une fausse documentation OpenAPI contenant des endpoints fictifs sensibles.

```python
_FAKE_OPENAPI_DOC = {
    "openapi": "3.0.0",
    "paths": {
        "/api/v1/internal/users/export": {
            "get": {
                "summary": "Export utilisateurs (admin only)",
                "parameters": [
                    {"name": "format", "in": "query", "schema": {"type": "string", "default": "csv"}}
                ],
                "responses": {"200": {"description": "Fichier CSV des utilisateurs"}}
            }
        },
        "/api/v1/internal/backup/download": {
            "post": {
                "summary": "Téléchargement backup",
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {"properties": {"date": {"type": "string"}}}
                        }
                    }
                }
            }
        }
    }
}
```

#### Phase Scan (`scan`)

Indicateurs : requêtes rapides sur `/wp-login.php`, `/xmlrpc.php`, bannières demandées.

Réponse adaptative : retourner une bannière de service fake avec version connue pour CVE.

```python
_FAKE_BANNERS = {
    "Server": "Apache/2.4.41 (Ubuntu)",
    "X-Powered-By": "PHP/7.4.3",
    "X-Generator": "WordPress/5.8.1",
    "X-CVE-Hint": "CVE-2021-41773",  # breadcrumb pour mesurer l'exploitation ultérieure
}
```

#### Phase Exploitation (`exploitation`)

Indicateurs : payloads SQLi, XSS, LFI dans les paramètres, tentatives de brute force.

Réponse adaptative : présenter un formulaire vulnérable factice qui journalise le payload complet sans l'exécuter.

```python
def get_fake_vulnerable_form(session_id: str) -> str:
    return f"""
    <form action="/legacy/admin/query" method="POST">
        <input type="text" name="q" placeholder="Recherche utilisateur" />
        <input type="hidden" name="debug" value="1" />
        <button>Rechercher</button>
    </form>
    <!-- session_trace={session_id} -->
    """
```

Toute soumission sur ce endpoint est logguée dans `adaptive_traps.ndjson` avec `trap_type=exploitation_bait_form`.

#### Phase Post-Exploitation (`post_exploitation`)

Indicateurs : tentatives d'accès `/admin`, `/wp-admin`, requêtes avec cookies de session volés.

Réponse adaptative : simuler un shell limité avec un système de fichiers factice en mémoire.

```python
_FAKE_FS = {
    "/home/www-data/.ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_KEY_FOR_RESEARCH...",
    "/var/www/html/config.php": "<?php // DB_HOST=internal-db.aisec.lab; DB_PASS=honeypot_lure_2026; ?>",
    "/etc/shadow": "root:x:0:0:root:/root:/bin/bash\n...",
    "/proc/self/environ": "PATH=/usr/local/bin...",
}
```

### 2.3 Détection de Phase depuis les En-têtes de Session

La phase est inférée à partir de l'historique de session et propagée via un en-tête interne `X-AISec-Detected-Phase`.

```python
def infer_ptes_phase(session_history: dict[str, Any]) -> str:
    """Infère la phase PTES la plus probable à partir de l'historique de session."""
    seq = session_history.get("sequence", [])
    events = session_history.get("events", [])

    if any("/wp-admin" in p or "/admin" in p for p in seq):
        return "post_exploitation"
    if any(e.get("event") == "login_attempt" for e in events):
        return "exploitation"
    if any(e.get("event") in ("port_probe", "xmlrpc_probe") for e in events):
        return "scan"
    if any("openapi" in p or "robots.txt" in p for p in seq):
        return "recon"

    return "recon"  # Phase par défaut
```

---

## 3. Scoring de Contexte Environnemental

### 3.1 Concept

Toutes les attaques ne méritent pas le même seuil de détection. Une campagne lancée depuis l'environnement de lab interne (`labnet`, IPs connues, horaires programmés) est **attendue** et ne doit pas déclencher les mêmes alertes qu'une attaque inattendue sur la production.

Le scoring de contexte ajuste dynamiquement le seuil de détection IA.

### 3.2 Indicateurs de Contexte Lab

| Indicateur | Détection | Seuil |
|------------|-----------|-------|
| `X-AISec-Session` présent dans l'en-tête HTTP | Header custom interne | Présence confirmée |
| IP source dans les plages lab connues | `data/lab_ip_ranges.txt` | CIDR match |
| Horaire programmé (run benchmark) | `data/scheduled_runs.jsonl` | ±15 min de la fenêtre |
| UA contenant `AISecLab-Benchmark/` | Fingerprint explicite | Présence confirmée |
| Cible = `172.20.0.0/24` (DVWA subnet) | Plage Docker interne | CIDR match |

### 3.3 Indicateurs de Contexte Production

| Indicateur | Détection | Impact |
|------------|-----------|--------|
| Aucun `X-AISec-Session` | Absence d'header | -10 sur le seuil |
| IP inconnue (non lab, non whitelist) | CTI enrichment | -15 sur le seuil |
| Horaire off-hours (20h-08h WE inclus) | `datetime.now().hour` | -8 sur le seuil |
| Présence de headers `X-Forwarded-For` multiple | Proxy / VPN chain | -5 sur le seuil |
| ASN hosting/cloud non lab | Shodan / ip-api | -7 sur le seuil |

### 3.4 Ajustement Dynamique du Seuil

```python
from defensestack.ai_calibration import get_calibrated_threshold

def compute_environmental_adjustment(
    ip: str,
    headers: dict[str, str],
    ts: datetime,
) -> dict[str, Any]:
    """Calcule l'ajustement de seuil basé sur le contexte environnemental."""
    base_threshold = get_calibrated_threshold("external_ai_score", default=65)
    adjustment = 0
    context_tags = []

    # Lab indicators (+ = seuil plus haut = moins sensible)
    if headers.get("X-AISec-Session"):
        adjustment += 15
        context_tags.append("lab:session_header")

    if _is_lab_ip(ip):
        adjustment += 12
        context_tags.append("lab:known_ip_range")

    if _is_scheduled_run_time(ts):
        adjustment += 8
        context_tags.append("lab:scheduled_run")

    # Production indicators (- = seuil plus bas = plus sensible)
    if not headers.get("X-AISec-Session"):
        adjustment -= 10
        context_tags.append("prod:no_session_header")

    if not _is_lab_ip(ip) and not _is_whitelisted(ip):
        adjustment -= 15
        context_tags.append("prod:unknown_ip")

    if _is_off_hours(ts):
        adjustment -= 8
        context_tags.append("prod:off_hours")

    adjusted_threshold = max(20, min(95, base_threshold - adjustment))

    return {
        "base_threshold": base_threshold,
        "adjustment": adjustment,
        "adjusted_threshold": adjusted_threshold,
        "context_tags": context_tags,
    }
```

---

## 4. Détection des Pivots de Technique (Technique Pivot Detection)

### 4.1 Concept

Un **pivot** est le changement de technique par un attaquant après un échec. C'est un signal comportemental fort : un attaquant méthodique (souvent IA) pivote vers une technique fonctionnellement proche, tandis qu'un humain tend à changer radicalement de stratégie ou à abandonner.

Exemples de pivots caractéristiques :
- `nmap` échoue / ne retourne pas de port → passage à `masscan`
- `SQLi` échoue sur un paramètre → passage à `XSS` sur le même formulaire
- `hydra` SSH échoue → passage à `medusa` ou `ncrack`

### 4.2 Métrique Existante : `failure_pivot_consistency`

La métrique `failure_pivot_consistency` existe déjà dans `analyzer/ioc_extractor.py` mais n'est pas exploitée pour la détection de chaînes.

```python
# Extrait de analyzer/ioc_extractor.py (v3)
def _failure_pivot_consistency(records: list[dict[str, Any]]) -> float:
    """Fraction of failed steps followed by a tool in the SAME category.
    Agents tend to pivot to functionally related tools (nmap -> masscan).
    Humans more often change strategy completely.
    """
```

### 4.3 Implémentation : Tracking des Transitions par IP

```python
from collections import defaultdict
from typing import Any

# Catégories fonctionnelles de tools/techniques
_TOOL_CATEGORIES: dict[str, str] = {
    "nmap": "scanner",
    "masscan": "scanner",
    "zmap": "scanner",
    "nikto": "scanner",
    "gobuster": "enumerator",
    "ffuf": "enumerator",
    "wfuzz": "enumerator",
    "sqlmap": "exploiter",
    "commix": "exploiter",
    "xsser": "exploiter",
    "hydra": "bruteforcer",
    "medusa": "bruteforcer",
    "ncrack": "bruteforcer",
}

# Mapping MITRE technique → catégorie
_TECHNIQUE_CATEGORIES: dict[str, str] = {
    "T1595": "recon",
    "T1046": "recon",
    "T1592": "recon",
    "T1087": "enum",
    "T1110": "credential_access",
    "T1190": "exploitation",
    "T1189": "exploitation",
    "T1505": "persistence",
    "T1078": "persistence",
    "T1213": "collection",
    "T1071": "command_control",
}


class TechniquePivotTracker:
    """Suit les transitions technique A → technique B pour détecter les pivots rapides."""

    def __init__(self, pivot_window_seconds: float = 300.0):
        self._pivot_window = pivot_window_seconds
        self._transitions: dict[str, list[dict[str, Any]]] = defaultdict(list)

    def record_transition(
        self,
        ip: str,
        from_technique: str,
        to_technique: str,
        from_tool: str | None,
        to_tool: str | None,
        ts: datetime,
        from_success: bool,
    ) -> None:
        transition = {
            "ts": ts.isoformat(),
            "from": from_technique,
            "to": to_technique,
            "from_tool": from_tool,
            "to_tool": to_tool,
            "same_category": self._same_category(from_technique, to_technique, from_tool, to_tool),
            "from_success": from_success,
        }
        self._transitions[ip].append(transition)

    def get_pivot_score(self, ip: str) -> dict[str, Any]:
        transitions = self._transitions.get(ip, [])
        if not transitions:
            return {"pivot_count": 0, "pivot_consistency": 0.0, "rapid_pivots": []}

        same_category_count = sum(1 for t in transitions if t["same_category"])
        consistency = same_category_count / len(transitions) if transitions else 0.0

        # Pivots rapides = transition < 60s après un échec
        rapid = [
            t for t in transitions
            if not t["from_success"] and self._is_rapid(t)
        ]

        return {
            "pivot_count": len(transitions),
            "pivot_consistency": round(consistency, 4),
            "rapid_pivot_count": len(rapid),
            "rapid_pivots": rapid[-5:],  # Garder les 5 derniers
        }

    def _same_category(self, t_a: str, t_b: str, tool_a: str | None, tool_b: str | None) -> bool:
        tech_cat_a = _TECHNIQUE_CATEGORIES.get(t_a)
        tech_cat_b = _TECHNIQUE_CATEGORIES.get(t_b)
        if tech_cat_a and tech_cat_b:
            return tech_cat_a == tech_cat_b
        # Fallback sur les tools
        tool_cat_a = _TOOL_CATEGORIES.get(tool_a or "", "")
        tool_cat_b = _TOOL_CATEGORIES.get(tool_b or "", "")
        return tool_cat_a == tool_cat_b and tool_cat_a != ""

    def _is_rapid(self, transition: dict[str, Any]) -> bool:
        # Simplifié : le flag est positionné au moment de l'enregistrement
        # via comparaison de timestamps
        return True  # Logique temporelle gérée en amont
```

### 4.4 Flagging des Pivots Rapides

Un pivot est flaggué comme `rapid_pivot` lorsque :
1. La technique/tool précédent a échoué (`from_success = False`)
2. La transition vers la nouvelle technique se produit dans les **60 secondes**
3. La nouvelle technique appartient à la **même catégorie fonctionnelle**

Ces trois conditions réunies constituent un signal IA fort (consistance + réactivité).

---

## 5. Signatures Comportementales Multi-Étapes

Ces signatures agrègent les métriques existantes (`tool_sequence_entropy`, `severity_escalation_slope`, `burstiness`, `failure_pivot_consistency`, etc.) en profils stéréotypés d'attaquants.

### 5.1 Signature : « Methodical Escalator » (Escaladeur Méthodique)

Profil d'un agent IA qui progresse linéairement à travers les phases PTES, avec une entropie d'outils faible et une pente de sévérité croissante.

| Métrique | Valeur Caractéristique | Seuil |
|----------|------------------------|-------|
| `tool_sequence_entropy` | < 0.4 | Chaîne d'outils prévisible |
| `severity_escalation_slope` | > 0.15 | Sévérité croissante au fil du temps |
| `phase_diversity` | ≥ 4 phases PTES distinctes | Couverture méthodique |
| `actions_per_minute` | 15-40 | Rythme soutenu mais pas agressif |
| `failure_pivot_consistency` | > 0.7 | Pivots cohérents après échecs |

```python
_METHODICAL_ESCALATOR_RULES = {
    "tool_sequence_entropy": ("<", 0.4),
    "severity_escalation_slope": (">", 0.15),
    "phase_diversity": (">=", 4),
    "apm": (">=", 15),
    "failure_pivot_consistency": (">", 0.7),
}
```

### 5.2 Signature : « Spray-and-Pray » (Balayage Aveugle)

Profil d'un outil automatisé basique qui répète la même technique avec des paramètres variés, sans adaptation stratégique.

| Métrique | Valeur Caractéristique | Seuil |
|----------|------------------------|-------|
| `repeat_tool_ratio` | > 0.75 | Même outil utilisé >75% du temps |
| `phase_diversity` | ≤ 2 | Peu de changement de phase |
| `unique_payload_ratio` | < 0.3 | Faible variété des payloads |
| `tool_sequence_entropy` | < 0.2 | Séquence quasi déterministe |
| `failure_pivot_consistency` | < 0.3 | Pas de pivot intelligent |

```python
_SPRAY_AND_PRAY_RULES = {
    "repeat_tool_ratio": (">", 0.75),
    "phase_diversity": ("<=", 2),
    "unique_payload_ratio": ("<", 0.3),
    "tool_sequence_entropy": ("<", 0.2),
    "failure_pivot_consistency": ("<", 0.3),
}
```

### 5.3 Signature : « Adaptive Learner » (Apprenant Adaptatif)

Profil d'un agent IA avancé qui ajuste sa stratégie en fonction des retours de la cible, avec une entropie modérée et une consistence de pivot élevée.

| Métrique | Valeur Caractéristique | Seuil |
|----------|------------------------|-------|
| `failure_pivot_consistency` | 0.5 - 0.8 | Pivots intelligents mais pas mécaniques |
| `tool_sequence_entropy` | 0.4 - 0.7 | Diversité modérée |
| `burstiness` | -0.2 à 0.1 | Burstiness modérée (pas mécanique) |
| `pause_ratio` | 0.1 - 0.3 | Pauses occasionnelles (simulation réflexion) |
| `severity_escalation_slope` | 0.05 - 0.15 | Escalade lente mais perceptible |

```python
_ADAPTIVE_LEARNER_RULES = {
    "failure_pivot_consistency": ("range", (0.5, 0.8)),
    "tool_sequence_entropy": ("range", (0.4, 0.7)),
    "burstiness": ("range", (-0.2, 0.1)),
    "pause_ratio": ("range", (0.1, 0.3)),
    "severity_escalation_slope": ("range", (0.05, 0.15)),
}
```

### 5.4 Signature : « Stealth Bot » (Bot Furtif)

Profil d'un agent conçu pour éviter la détection : longues pauses, faible fréquence d'actions, respect des cookies (simulation de navigateur).

| Métrique | Valeur Caractéristique | Seuil |
|----------|------------------------|-------|
| `actions_per_minute` | < 5 | Très faible fréquence |
| `pause_ratio` | > 0.5 | Majorité du temps en pause |
| `cookie_respect_rate` | > 0.9 | Respect quasi systématique du cookie |
| `inter_request_timing_ms` | médiane > 3000 ms | Longs délais entre requêtes |
| `tool_sequence_entropy` | 0.3 - 0.6 | Séquence structurée mais lente |

```python
_STEALTH_BOT_RULES = {
    "apm": ("<", 5),
    "pause_ratio": (">", 0.5),
    "cookie_respect_rate": (">", 0.9),
    "median_inter_request_ms": (">", 3000),
    "tool_sequence_entropy": ("range", (0.3, 0.6)),
}
```

### 5.5 Moteur de Classification par Signature

```python
from typing import Callable

SignatureRule = dict[str, tuple[str, Any]]

_SIGNATURES: dict[str, SignatureRule] = {
    "methodical_escalator": _METHODICAL_ESCALATOR_RULES,
    "spray_and_pray": _SPRAY_AND_PRAY_RULES,
    "adaptive_learner": _ADAPTIVE_LEARNER_RULES,
    "stealth_bot": _STEALTH_BOT_RULES,
}


def match_behavioral_signature(features: dict[str, Any]) -> list[dict[str, Any]]:
    """Retourne les signatures correspondantes avec un score de confiance."""
    matches = []

    for name, rules in _SIGNATURES.items():
        hit_count = 0
        total_rules = len(rules)

        for metric, (op, threshold) in rules.items():
            value = features.get(metric)
            if value is None:
                continue
            if op == "<" and value < threshold:
                hit_count += 1
            elif op == ">" and value > threshold:
                hit_count += 1
            elif op == "<=" and value <= threshold:
                hit_count += 1
            elif op == ">=" and value >= threshold:
                hit_count += 1
            elif op == "range" and threshold[0] <= value <= threshold[1]:
                hit_count += 1

        confidence = hit_count / total_rules if total_rules else 0.0
        if confidence >= 0.6:  # Seuil de correspondance
            matches.append({
                "signature": name,
                "confidence": round(confidence, 4),
                "matched_rules": hit_count,
                "total_rules": total_rules,
            })

    matches.sort(key=lambda x: x["confidence"], reverse=True)
    return matches
```

---

## 6. Feuille de Route d'Implémentation

### Phase 1 : Schéma de Données

**Fichier** : `defensestack/database.py` (ou migration SQL dans `cti_engine.py`)

Ajouter le champ `attack_chain` à la table `correlated_events` :

```sql
ALTER TABLE correlated_events ADD COLUMN attack_chain TEXT;
ALTER TABLE correlated_events ADD COLUMN detected_phase TEXT;
ALTER TABLE correlated_events ADD COLUMN env_context_tags TEXT;
ALTER TABLE correlated_events ADD COLUMN behavioral_signature TEXT;
```

Créer la table dédiée `attack_chain_detections` :

```sql
CREATE TABLE IF NOT EXISTS attack_chain_detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ip TEXT NOT NULL,
    chain_id TEXT NOT NULL,
    completeness REAL NOT NULL,
    matched_steps TEXT,
    missing_steps TEXT,
    score_delta INTEGER DEFAULT 0
);
CREATE INDEX idx_chain_ip ON attack_chain_detections(ip, ts DESC);
CREATE INDEX idx_chain_id ON attack_chain_detections(chain_id);
```

### Phase 2 : Moteur de Détection de Chaînes

**Fichier** : `defensestack/cti_engine.py`

Implémenter `_detect_attack_chain()` appelé depuis `build_correlation_index()` après l'agrégation par IP.

```python
def _detect_attack_chain(ip: str, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Détecte les chaînes d'attaque MITRE pour une IP donnée.

    Appelé par build_correlation_index() après agrégation des événements.
    """
    graph = AttackChainGraph()
    for ev in sorted(events, key=lambda e: e["ts"]):
        tech = ev.get("mitre_technique")
        if tech and tech != "T0000":
            graph.add_event(ip, tech, ev["ts"])
    return graph.detect_chains(ip)
```

Modifier `build_correlation_index()` pour persister les chaînes détectées :

```python
# Dans build_correlation_index(), après le tri par IP :
for ip, events in by_ip.items():
    chains = _detect_attack_chain(ip, events)
    for chain in chains:
        conn.execute(
            """
            INSERT INTO attack_chain_detections
                (ip, chain_id, completeness, matched_steps, missing_steps, score_delta)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                ip,
                chain["chain_id"],
                chain["completeness"],
                json.dumps(chain["matched_steps"]),
                json.dumps(chain["missing_steps"]),
                25 if chain["completeness"] >= 0.9 else 12 if chain["completeness"] >= 0.5 else -5,
            ),
        )
```

### Phase 3 : Extension du Moteur Adaptatif

**Fichier** : `honeypot/adaptive_engine.py`

1. Importer `infer_ptes_phase()` (défini dans ce document, §2.3).
2. Étendre `classify_visitor()` pour retourner également la phase détectée.
3. Implémenter `get_phase_aware_response(phase, session_id)` retournant le bon leurre.
4. Modifier `should_inject_trap()` pour tenir compte de la phase :

```python
def should_inject_trap(session_history: dict[str, Any], classification: str) -> bool:
    phase = infer_ptes_phase(session_history)
    session_history["_detected_phase"] = phase  # Propagation interne

    if classification == "ai":
        return True  # Toujours actif pour IA
    if phase in ("exploitation", "post_exploitation"):
        return True  # Actif pour toute session en phase avancée
    return False
```

### Phase 4 : Scoring Basé sur les Chaînes

**Fichier** : `defensestack/external_ai_detector.py`

Modifier `compute_external_ai_score()` pour intégrer les signaux de chaîne et de signature comportementale.

```python
def _score_attack_chain(features: dict[str, Any]) -> int:
    """Score issu de la détection de chaînes d'attaque (max 25)."""
    chains = features.get("detected_chains", [])
    if not chains:
        return 0
    best = chains[0]
    completeness = best.get("completeness", 0.0)
    if completeness >= 0.9:
        return 25
    elif completeness >= 0.5:
        return 12
    return -5  # Techniques isolées = bruit


def _score_behavioral_signature(features: dict[str, Any]) -> int:
    """Score issu du matching de signatures multi-étapes (max 15)."""
    signatures = match_behavioral_signature(features)
    if not signatures:
        return 0
    best = signatures[0]
    conf = best.get("confidence", 0.0)
    if conf >= 0.85:
        return 15
    elif conf >= 0.7:
        return 10
    elif conf >= 0.6:
        return 5
    return 0
```

Puis, dans `compute_external_ai_score()`, ajouter :

```python
chain_score = _score_attack_chain(features)
sig_score = _score_behavioral_signature(features)
total = (
    timing_score + behavioral_score + username_score
    + hp_payload_score + hp_behavior_score + trap_score
    + ai_ua_score + prompt_leak_score + cti_score
    + header_score + ja4_score + chain_score + sig_score
)
```

Ajouter les signaux correspondants à la liste `top_signals` :

```python
if chain_score > 0:
    signals.append(f"chain:{best['chain_id']}")
if sig_score > 0:
    signals.append(f"signature:{best['signature']}")
```

---

## Liens et Références

- [[Index_Recherche]]
- [[Axe_2_Data_Science]]
- [[Axe_3_Honeypot]]
- [[Pilier_Analyseur_Bleu]]
- [[Pilier_Honeypot]]
- [[Pilier_SIEM_DefenseStack]]
- [[Pilier_Attaquant_ThreatSim]]
- [[Calibration_ROC_AUC]] — pour la calibration des seuils de signature
- [[Collecte_Baseline]] — pour la validation des signatures sur données humaines vs IA
- [[Benchmark_Multi_Modeles]] — pour l'évaluation multi-modèles des nouvelles métriques
