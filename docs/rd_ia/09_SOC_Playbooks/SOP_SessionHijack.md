---
type: sop
threat: Session Hijacking / Fixation
severity_default: High
tags: [session, owasp-a07, cwe-384, authentication]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Détournement de Session (Hijacking / Fixation)

## Indicateurs de Compromission (IOCs)

**Signaux dans les requêtes :**
- Même cookie de session (`session_id`, `PHPSESSID`, `JSESSIONID`) depuis plusieurs IP/ASN en peu de temps
- Rotation d'`User-Agent` pour un ID de session identique (impossible sur un vrai navigateur)
- ID de session fourni en paramètre URL (`?sid=`) puis réutilisé → fixation
- Brute-force / énumération d'identifiants de session (valeurs séquentielles ou faible entropie)
- Cookie sans changement après login (pas de régénération → fixation possible)
- En-tête `Cookie` présent sur des requêtes provenant d'un `Referer`/`Origin` tiers

**Comportement (signaux IA) :**
- Test de nombreux `session_id` volés/prédits en rafale (CoV timing < 0.2)
- Replay du même token depuis un ASN datacenter alors que la création venait d'un ASN résidentiel
- Sondage post-hijack de routes privilégiées (`/account`, `/admin`, `/api/me`) avec le token capturé

## Critères de Faux Positif

- Utilisateur mobile changeant de réseau (Wi-Fi ↔ 4G) → IP change, UA stable, même ASN régional
- Load-balancer / proxy d'entreprise partageant une IP de sortie pour plusieurs sessions
- Application SPA renvoyant le token en en-tête custom par design (pas en URL)
- Monitoring interne rejouant un token de test connu (à whitelister)

## Procédure de Qualification

1. **Un `session_id` utilisé depuis ≥ 2 IP d'ASN différents** dans une courte fenêtre → suspect
2. **Changement d'UA pour le même token** → TP probable (deux clients distincts)
3. **Accès réussi (200) à une route privilégiée** avec un token dont l'origine diffère → TP High
4. **ID de session en paramètre URL réutilisé après login** → TP fixation
5. **IP change mais UA + ASN régional stables** (mobilité) → probable FP

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|----------|------------|--------|
| Token réutilisé + accès route admin réussi | Critical | 0.94 | block |
| Même session, ASN datacenter ≠ ASN de création | High | 0.90 | block |
| Changement d'UA pour un token identique | High | 0.88 | block |
| Fixation via `?sid=` réutilisé | High | 0.85 | block |
| Énumération de session à faible entropie | Medium | 0.80 | alert |
| IP change, UA/ASN régional stables (mobilité) | Low — FP | 0.82 | observe |

## Escalade si...
- Le token détourné donne accès à un compte admin ou à des données sensibles
- Régénération de session absente au login (faille de fixation exploitable à grande échelle)
- Corrélation avec un XSS antérieur exfiltrant `document.cookie` (chaîne vol → replay)
- Le même token apparaît sur plusieurs comptes → session pooling / vol massif

## Action Post-Triage
- BLOCK : `apply_response(ip, 90, force=True, experiment_id="soc_session")`
- Invalider immédiatement le `session_id` concerné côté serveur (forcer une réauth)
- Vérifier `HttpOnly`, `Secure`, `SameSite`, et la régénération d'ID au login
- Corréler avec les IOCs XSS (SOP_XSS) si le token a pu être exfiltré côté client

## Références
- OWASP A07:2021 — Identification and Authentication Failures
- CWE-384 — Session Fixation
- MITRE ATT&CK T1539 — Steal Web Session Cookie
