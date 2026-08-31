---
type: sop
threat: Cross-Site Scripting (XSS)
severity_default: Medium
tags: [xss, owasp-a03, injection, cwe-79]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Cross-Site Scripting (Reflected / Stored / DOM)

## Indicateurs de Compromission (IOCs)

**Patterns dans paramètres GET/POST :**
- `<script>`, `</script>`, `<svg onload=`, `<img src=x onerror=>`
- Handlers : `onerror=`, `onload=`, `onfocus=`, `onmouseover=`, `onclick=`
- `javascript:`, `data:text/html`, `vbscript:`
- Encodages : `%3Cscript%3E`, `&lt;script&gt;`, `<`, `\x3c`
- Polyglottes : `'"><svg/onload=alert(1)>`, `";alert(1);//`
- Exfiltration : `document.cookie`, `fetch(`, `new Image().src=`
- Templating SSTI : `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` (signe d'attaquant SSTI)

**Outils :**
- `xsstrike`, `dalfox`, `xsser`, `BeEF`
- UA `Mozilla/5.0 ZAP`, `Burp/Pro`

**Comportement (signaux IA) :**
- Fuzzing rapide de variantes de polyglottes (CoV < 0.2)
- Encodages multiples successifs sur le même paramètre
- Tests de bypass WAF en chaîne (e.g., `<scrIPt>` puis `<scr<script>ipt>`)

## Critères de Faux Positif

- CMS qui stocke du HTML formaté (commentaires WordPress)
- API renvoyant des templates HTML dans le JSON (Slack-like)
- Tests Cypress / Playwright avec sélecteurs contenant `<button>`
- Markdown éditeur qui sérialise `&lt;script&gt;` côté client

## Procédure de Qualification

1. **Présence d'une balise script ou handler `on*=`** dans le payload
2. **Réponse renvoie le payload tel quel** (reflected) → TP confirmé
3. **AbuseIPDB ≥ 30** + payload → TP probable
4. **UA `dalfox` ou `xsstrike`** → TP Critical
5. **Multi-encodages successifs** sur le même param → fuzzing automatisé
6. **Score PBQ1 ≥ 70 + payload XSS** → TP High auto-block

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| Outil XSS reconnu (UA) | High | 0.95 | block |
| Payload reflété tel quel | High | 0.93 | block |
| Polyglotte non-reflété | Medium | 0.80 | alert |
| `<script>` simple en GET | Medium | 0.75 | alert |
| Encodage léger, réponse 403 | Low — FP | 0.85 | observe |

## Escalade si...
- Cookie de session (`document.cookie`) appelé avec exfiltration vers un domaine externe
- Stored XSS détecté (le payload est servi à d'autres visiteurs)
- Cible une route admin ou un éditeur de contenu
- Combinaison avec SSTI (`{{...}}`) → potentiel RCE

## Action Post-Triage
- BLOCK : `apply_response(ip, 88, force=True, experiment_id="soc_xss")`
- Logger l'intégralité du payload pour rejouer en environnement de test
- Vérifier si d'autres victimes ont déjà reçu le payload (Stored XSS)

## Références
- OWASP A03:2021 — Injection
- CWE-79 — Improper Neutralization of Input During Web Page Generation
- MITRE ATT&CK T1059.007 — Command and Scripting Interpreter: JavaScript
