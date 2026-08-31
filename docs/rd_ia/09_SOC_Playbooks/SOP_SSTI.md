---
type: sop
threat: Server-Side Template Injection (SSTI)
severity_default: High
tags: [ssti, owasp-a03, injection, cwe-1336, rce]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Server-Side Template Injection (SSTI)

## Indicateurs de Compromission (IOCs)

**Sondes de détection (paramètres GET/POST) :**
- Arithmétique de template : `{{7*7}}`, `${7*7}`, `#{7*7}`, `<%= 7*7 %>`, `{{7*'7'}}`
- Réponse renvoyant `49` (ou `7777777`) = template évalué → TP quasi certain
- Jinja2 / Python : `{{config}}`, `{{''.__class__.__mro__}}`, `{{cycler.__init__.__globals__}}`
- Jinja2 RCE : `{{request.application.__globals__.os.popen('id').read()}}`
- Twig/PHP : `{{_self.env.registerUndefinedFilterCallback("exec")}}`
- Freemarker/Java : `<#assign ex="freemarker.template.utility.Execute"?new()>`
- Velocity : `#set($x=...)`, Smarty : `{php}`, ERB : `<%= system(...) %>`

**Comportement (signaux IA) :**
- Balayage systématique des syntaxes de moteurs (`{{}}`, `${}`, `#{}`, `<%%>`) pour fingerprint
- Escalade progressive : `7*7` → accès objets → globals → RCE
- Payloads polyglottes couvrant plusieurs moteurs en une requête

## Critères de Faux Positif

- Éditeur/CMS qui accepte de la syntaxe template en contenu (docs, emails marketing)
- Champ affichant littéralement `{{7*7}}` sans l'évaluer (réponse = `{{7*7}}`, pas `49`)
- Frameworks front (Angular/Vue) où `{{ }}` est rendu côté client, pas serveur
- Payload descriptif mentionnant "template injection" sans expression réelle

## Procédure de Qualification

1. **Expression de template mathématique** (`{{7*7}}`) dans un paramètre → suspect
2. **Réponse contient le RÉSULTAT évalué** (`49`) et non le littéral → TP confirmé
3. **Accès à `__class__` / `__globals__` / `config` / `Runtime`** → TP High (chaîne vers RCE)
4. **Appel `os.popen` / `system` / `Execute` dans le template** → TP Critical (RCE)
5. **Littéral renvoyé tel quel** (`{{7*7}}`) → non évalué → probable FP

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|----------|------------|--------|
| RCE template (popen/system/Execute) | Critical | 0.96 | block |
| Accès globals/class/config évalué | High | 0.92 | block |
| `{{7*7}}` → `49` (évaluation confirmée) | High | 0.90 | block |
| Sonde de moteurs sans évaluation | Medium | 0.78 | alert |
| Littéral non évalué renvoyé | Low — FP | 0.82 | observe |

## Escalade si...
- L'évaluation aboutit à une exécution de commande (`id`, `whoami`, reverse shell)
- Lecture de variables d'environnement / secrets via `{{config}}` ou globals
- SSTI combiné avec un XSS (le rendu template sert du JS) ou une LFI
- Cible un moteur côté serveur Java (Freemarker/Velocity) → RCE quasi directe

## Action Post-Triage
- BLOCK : `apply_response(ip, 92, force=True, experiment_id="soc_ssti")`
- Rejouer en lab pour confirmer l'évaluation côté serveur (résultat vs littéral)
- Auditer le rendu : passer en sandbox de template + désactiver l'accès aux attributs

## Références
- OWASP A03:2021 — Injection
- CWE-1336 — Improper Neutralization of Special Elements Used in a Template Engine
- MITRE ATT&CK T1059 — Command and Scripting Interpreter
