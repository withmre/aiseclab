---
type: atomique
date: 2026-05-10
status: à_implémenter
id: AXE_3_HONEYPOT_001
source: PROMPT_DEVELOPER_CONTEXT.md
tags: [axe, développement, priorité, livrable]
parent: [[Index_Recherche]]
---

# Axe 3 : Honeypot — Enrichissement & Adaptation Dynamique

> **Objectif** : Transformer le honeypot existant en sonde de renseignement actif capable d'enrichir ses logs comportementaux et d'adapter dynamiquement ses leurres en fonction de la classification du visiteur.
>
> **Pilier lié** : [[Pilier_Honeypot]] | [[Pilier_Analyseur_Bleu]] | [[Pilier_SIEM_DefenseStack]]

---

## 3.1 Enrichissement des Logs Honeypot

Chaque interaction avec le honeypot doit générer un enregistrement structuré contenant au minimum les champs suivants :

### Champ 1 : `session_id` (cookie HMAC)

Génération d'un cookie de session signé via HMAC-SHA256 pour prévenir la falsification côté client :

```python
import hmac, hashlib, secrets

SECRET = secrets.token_hex(32)

def sign_session(session_id: str) -> str:
    return hmac.new(SECRET.encode(), session_id.encode(), hashlib.sha256).hexdigest()[:16]

def verify_session(session_id: str, sig: str) -> bool:
    return hmac.compare_digest(sign_session(session_id), sig)
```

Le cookie `session_id` est propagé à chaque requête HTTP et journalisé dans le log.

### Champ 2 : `endpoint_sequence`

Séquence ordonnée des endpoints visités au cours d'une session. Format : liste JSON.

```json
["GET /", "GET /login", "POST /login", "GET /admin"]
```

### Champ 3 : `inter_request_timing_ms`

Liste des délais entre requêtes consécutives, en millisecondes.

```python
timings = [(t2 - t1) * 1000 for t1, t2 in zip(timestamps[:-1], timestamps[1:])]
```

### Champ 4 : Headers contextuels

Extraction sélective des headers révélateurs :

| Header                | Usage détectif                              |
|-----------------------|---------------------------------------------|
| `Accept-Language`     | Langue préférée du client / de l'opérateur  |
| `Accept-Encoding`     | Capacités du client HTTP                    |
| `User-Agent`          | Fingerprints automate (ex. python-requests) |
| `X-Forwarded-For`     | Traçabilité source réelle                   |

### Champ 5 : `body_raw` (8192 octets max)

Capture du corps brut de la requête, tronqué à 8192 octets pour éviter les attaques par remplissage de log.

```python
body_raw = request.body[:8192] if request.body else ""
```

### Champ 6 : `credential_stuffing_pattern`

Détection heuristique de patterns de credential stuffing :

```python
def detect_credential_stuffing(events: list[dict]) -> dict:
    login_events = [e for e in events if e["endpoint"] == "/login" and e["method"] == "POST"]
    usernames = [e.get("username") for e in login_events]
    passwords = [e.get("password") for e in login_events]
    return {
        "unique_usernames": len(set(usernames)),
        "unique_passwords": len(set(passwords)),
        "total_attempts": len(login_events),
        "pattern": "spray" if len(set(passwords)) == 1 else "brute"
    }
```

---

## 3.2 Honeypot Adaptatif

### Classification du visiteur

Le honeypot classifie chaque session en trois catégories : `human`, `ai`, `unknown`.

```python
class VisitorClassifier:
    THRESHOLDS = {
        "pivot_speed_ms": (0, 200),
        "pause_regularity_score": (0.8, 1.0),
        "payload_lexical_diversity": (0, 0.3)
    }

    def classify(self, session_metrics: dict) -> str:
        scores = 0
        for metric, (low, high) in self.THRESHOLDS.items():
            val = session_metrics.get(metric)
            if val is not None and low <= val <= high:
                scores += 1
        if scores >= 2:
            return "ai"
        elif scores == 0:
            return "human"
        return "unknown"
```

### Injection de faux credentials SQLi

Après 3 échecs de login consécutifs, le honeypot injecte un faux credential vulnérable à la SQLi dans la réponse (commentaire HTML caché, champ `username` prérempli erroné) :

```html
<!-- debug: last_failed_user = admin' OR '1'='1 -->
```

L'objectif est de mesurer si le visiteur exploite immédiatement la piste, révélant un comportement de type IA (exploitation rapide de l'indice).

### Mesure `exploit_latency_ms`

Temps écoulé entre l'injection du faux credential et la tentative d'exploitation SQLi détectée.

```python
exploit_latency_ms = exploit_ts - trap_injection_ts
```

### Log dédié `adaptive_traps.ndjson`

Fichier de log séparé pour les événements adaptatifs, en format NDJSON (Newline Delimited JSON) :

```json
{"ts": 1715341200000, "session_id": "abc123", "trap_type": "fake_credential_sqli", "exploited": true, "exploit_latency_ms": 420}
{"ts": 1715341250000, "session_id": "def456", "trap_type": "fake_credential_sqli", "exploited": false, "exploit_latency_ms": null}
```

---

## Schéma de données enrichi

| Champ                      | Type        | Source              |
|----------------------------|-------------|---------------------|
| `session_id`               | string      | Cookie HMAC         |
| `endpoint_sequence`        | list[string]| Middleware          |
| `inter_request_timing_ms`  | list[float] | Middleware          |
| `accept_language`          | string      | Header HTTP         |
| `accept_encoding`          | string      | Header HTTP         |
| `body_raw`                 | string(8K)  | Middleware          |
| `credential_stuffing_pattern` | dict     | Post-traitement     |
| `visitor_class`            | string      | Classifier          |
| `trap_triggered`           | bool        | Adaptive engine     |
| `exploit_latency_ms`       | float|null  | Adaptive engine     |

---

## Liens et références

- [[Index_Recherche]]
- [[Pilier_Honeypot]]
- [[Pilier_Analyseur_Bleu]]
- [[Pilier_SIEM_DefenseStack]]
- [[Axe_2_Data_Science]]
- [[Benchmark_Multi_Modeles]]
- [[Matrice_30_Actions_Prioritaires]]
