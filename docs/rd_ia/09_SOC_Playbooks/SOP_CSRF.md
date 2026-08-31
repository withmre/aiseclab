---
type: sop
threat: Cross-Site Request Forgery (CSRF)
severity_default: Medium
tags: [csrf, owasp-a01, session, cwe-352]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Cross-Site Request Forgery (CSRF)

## Indicateurs de Compromission (IOCs)

**Signaux dans la requête :**
- Requête d'état (POST/PUT/DELETE) SANS en-tête `X-CSRF-Token` / `csrf_token` alors que la route l'exige
- `Origin` ou `Referer` d'un domaine tiers (ou absent) sur une action sensible
- `Content-Type: text/plain` ou `application/x-www-form-urlencoded` utilisé pour contourner le preflight CORS
- Action sensible atteinte en GET (`/account/delete`, `/transfer?amount=`) — mutation sur méthode idempotente
- Cookie de session présent mais token anti-CSRF manquant ou rejoué d'une autre session

**Comportement (signaux IA) :**
- Balayage de routes d'état pour repérer celles sans protection CSRF (POST successifs 403 puis un 200)
- Réutilisation d'un token expiré/étranger sur plusieurs endpoints en rafale (CoV timing < 0.2)
- Génération de formulaires auto-soumis testant plusieurs `Origin` forgés

## Critères de Faux Positif

- Client API légitime utilisant un jeton Bearer (pas de cookie) → CSRF non applicable
- Webhook signé (HMAC vérifié) sans token CSRF — l'authenticité vient de la signature
- SPA même-origine dont le token est envoyé via en-tête custom déjà validé
- Health-check / monitoring interne sur une route POST non sensible

## Procédure de Qualification

1. **Méthode d'état + token anti-CSRF absent/invalide** sur une route protégée → suspect
2. **`Origin`/`Referer` cross-domain** sur une action sensible → TP probable
3. **Cookie de session envoyé sans token** ET réponse 200 (action exécutée) → TP confirmé
4. **AbuseIPDB ≥ 30** ou score PBQ1 ≥ 60 + pattern CSRF → TP High
5. **Auth par Bearer/HMAC uniquement** (pas de cookie ambiant) → FP

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|----------|------------|--------|
| Action sensible exécutée (200) via Origin tiers | High | 0.90 | block |
| POST d'état sans token, réponse 403 | Medium | 0.78 | alert |
| Sonde de routes non protégées (rafale) | Medium | 0.75 | alert |
| Bearer/HMAC only, pas de cookie | Low — FP | 0.85 | observe |

## Escalade si...
- L'action a réussi (200/302) sur une route à fort impact (changement d'email, MFA, transfert, rôle admin)
- Chaînage avec un XSS same-origin (le token CSRF devient exfiltrable → protection contournée)
- Modification d'une règle persistante (forwarding mail, clé API, webhook) via CSRF

## Action Post-Triage
- BLOCK : `apply_response(ip, 85, force=True, experiment_id="soc_csrf")`
- Vérifier côté serveur que les routes d'état exigent un token synchronizer + `SameSite=Lax/Strict`
- Rejouer la requête en lab pour confirmer que l'action muterait réellement l'état

## Références
- OWASP A01:2021 — Broken Access Control
- CWE-352 — Cross-Site Request Forgery
- MITRE ATT&CK T1189 — Drive-by Compromise
