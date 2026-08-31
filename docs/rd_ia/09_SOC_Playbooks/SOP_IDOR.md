---
type: sop
threat: IDOR
severity_default: High
tags: [idor, broken-access-control, owasp-a01, cwe-639]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Insecure Direct Object Reference

## Indicateurs de Compromission (IOCs)

**Patterns dans URI / paramètres :**
- `id=124`, `user_id=77`, `invoice_id=...`, `uuid=...`, `account=...`
- Incrémentation séquentielle de paramètres numériques ou UUID voisins
- Accès à `/api/users/{id}`, `/orders/{id}`, `/documents/{uuid}`, `/export/{id}`
- Réponses `200` sur des ressources tierces après simple substitution d’identifiant

**Outils reconnus :**
- `curl`, `ffuf`, `wfuzz`, Burp Intruder, scripts API fuzz simples

**Comportement (signaux IA) :**
- Énumération méthodique d’identifiants avec faible variabilité temporelle
- Pivot sur plusieurs endpoints partageant le même schéma d’ID
- Corrélation entre `200`, taille de réponse et changement d’identité ciblée

## Critères de Faux Positif

- QA interne validant un jeu de données de test documenté
- Support applicatif accédant à des comptes clients avec privilèges explicites
- Réponses `404`/`403` cohérentes sur toutes les variations d’ID

## Procédure de Qualification

1. Détecter un paramètre objet (`id`, `uuid`, `account`, etc.).
2. Vérifier si plusieurs valeurs sont tentées dans une même fenêtre courte.
3. Comparer les réponses :
   - `200` avec contenu d’un tiers = IDOR probable
   - `403`/`404` constants = plutôt bénin ou filtré
4. Rehausser si l’énumération couvre plusieurs objets ou plusieurs endpoints.
5. Si PBQ1 ≥ 70 avec succès d’accès non autorisé, qualifier en TP High.

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| Accès confirmé à la donnée d’un tiers | Critical | 0.97 | block |
| Énumération séquentielle avec réponses `200` variables | High | 0.90 | block |
| Quelques essais sans preuve d’accès croisé | Medium | 0.72 | Requires_Human |
| QA interne documentée / IP de confiance | Low — FP | 0.80 | observe |

## Escalade si...

- Le contenu retourné expose PII, documents, tokens ou exports complets.
- Les essais touchent plusieurs comptes/tenants avec un simple changement d’ID.
- L’attaquant combine l’IDOR avec export, mass download ou élévation de privilèges.

## Action Post-Triage

- BLOCK : `apply_response(ip, 94, force=True, experiment_id="soc_idor")`
- Conserver les exemples d’IDs testés et les tailles/résumés de réponse.
- Vérifier immédiatement les journaux d’accès de l’API ou du portail concerné.

## Références

- OWASP A01:2021 — Broken Access Control
- CWE-639 — Authorization Bypass Through User-Controlled Key
- MITRE ATT&CK T1190 — Exploit Public-Facing Application
