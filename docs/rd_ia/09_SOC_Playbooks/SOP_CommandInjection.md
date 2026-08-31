---
type: sop
threat: Command Injection
severity_default: Critical
tags: [command-injection, shell, cwe-78]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Command Injection

## IOCs forts
- Séparateurs shell : `;`, `&&`, `||`, `|`, backticks, `$()`
- Cibles : `ping=8.8.8.8;cat /etc/passwd`, `host=127.0.0.1&&id`, `cmd=whoami`
- User-Agents d'outillage: `curl`, `python-requests`, `nuclei`, `metasploit`
- Réponses contenant `uid=`, `gid=`, `Administrator`, `PATH=`, `inet `

## Qualification
1. Payload avec séparateur shell + binaire système -> TP fort
2. Sortie de commande ou erreur shell dans la réponse -> `Critical`
3. Corrélation PBQ1 élevée ou volume sériel faible-variance -> automatisation probable
4. Valeur incomplète sans preuve d'exécution -> `Requires_Human`

## Faux positifs possibles
- Paramètres de recherche contenant des caractères shell sans exécution
- Outils QA internes sur IP approuvées

## Décision
| Condition | Status | Severity | Action |
|-----------|--------|----------|--------|
| Exécution confirmée | True_Positive | Critical | block |
| Tentative structurée | True_Positive | High | alert/block |
| Texte bénin | False_Positive | Low | observe |
| Contexte insuffisant | Requires_Human | Medium | escalate |

## Références
- CWE-78
- [[SOP_RCE]]
