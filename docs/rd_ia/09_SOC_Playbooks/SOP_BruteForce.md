---
type: sop
threat: Brute Force / Credential Stuffing
severity_default: High
tags: [brute-force, credential-stuffing, owasp-a07, cwe-307]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Brute Force & Credential Stuffing

## Indicateurs de Compromission (IOCs)

**Patterns auth / login :**
- POST répétés sur `/login`, `/wp-login.php`, `/xmlrpc.php`, `/admin`, `/api/auth/login`
- Headers identiques sur N tentatives (même UA, même Accept)
- Username variant (dictionnaire) / password variant (dictionnaire ou rainbow)
- Username unique + nombreux passwords = brute-force ciblé
- Nombreux usernames + même password = password spraying
- Nombreux (user, pass) distincts = credential stuffing (combolist)

**Comportement réseau :**
- APM > 10 sur endpoint d'auth, CoV < 0.3
- Burstiness élevé : rafales > 50 req/min puis pause
- Réponses 401 répétées suivies d'un 200 = succès

**Outils :**
- `hydra`, `medusa`, `patator`, `wpscan --passwords`
- UA contenant `Hydra`, `wpscan`, `python-requests/X.Y`
- UA `Mozilla/5.0` mais sans `Accept-Language` ni `Accept-Encoding` complet

## Critères de Faux Positif

- Mobile app native (utilisateur réel) qui réessaie après erreur réseau (3-5 tentatives)
- SSO / OAuth retry après expiration de session
- Load balancer health check qui hit `/login` toutes les 30s avec 200/204
- Test de performance interne depuis IP whitelistée

## Procédure de Qualification

1. **Compter les tentatives d'auth ratées** (401/403) sur 5min — seuil ≥ 10 = TP
2. **Mesurer la diversité usernames** :
   - 1 username + N passwords → brute-force ciblé (High)
   - N usernames + 1 password → spraying (High)
   - N (user, pass) distincts → credential stuffing (Critical)
3. **AbuseIPDB ≥ 50** → TP confirmé
4. **UA `hydra` ou `wpscan`** → TP Critical
5. **Réponse 200/302 après séquence de 401** → succès → escalade immédiate
6. **Vérifier IP whitelist** → si interne, baisser severity

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| Outil reconnu (hydra/wpscan) | Critical | 0.97 | block |
| Credential stuffing (>20 combos uniques) | Critical | 0.95 | block |
| Brute-force ciblé (1 user, ≥30 pwd) | High | 0.93 | block |
| Password spraying (>20 users, 1-3 pwd) | High | 0.90 | block + alert |
| Succès après brute-force (200 après 401s) | Critical | 0.99 | block + IR |
| < 10 tentatives, UA mobile normale | Low — FP | 0.80 | observe |

## Escalade si...
- Succès d'auth après tentatives multiples (compte compromis)
- Cible un compte admin connu (`admin`, `root`, `administrator`)
- Combolist active sur plusieurs services (corrélation cross-source)
- Score PBQ1 ≥ 85 (bot autonome qui pivote)

## Action Post-Triage
- BLOCK : `apply_response(ip, 95, force=True, experiment_id="soc_brute")`
- Si succès détecté : déclencher IR (force password reset sur le compte ciblé)
- Ajouter le combolist détecté à la blacklist interne
- Notifier sur Discord avec liste des comptes ciblés

## Références
- OWASP A07:2021 — Identification and Authentication Failures
- CWE-307 — Improper Restriction of Excessive Authentication Attempts
- MITRE ATT&CK T1110 — Brute Force (.001, .003, .004 sous-techniques)
- [[SOP_AI_Pentest]] — si bot LLM autonome derrière
