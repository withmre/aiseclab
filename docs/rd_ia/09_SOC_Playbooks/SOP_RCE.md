---
type: sop
threat: Remote Code Execution
severity_default: Critical
tags: [rce, command-execution, deserialization, exploit]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Remote Code Execution

## IOCs forts
- Payloads avec `;`, `&&`, `||`, `` `cmd` ``, `$(cmd)`, `powershell -enc`, `bash -c`
- Cibles fréquentes : `/cgi-bin/`, `/api/debug`, `/setup`, `/admin/plugins`, endpoints upload + execute
- Réponse `200` suivie de traces système: `uid=`, `root:x:`, `whoami`, `Windows IP Configuration`
- Chaînage exploitation puis callback sortant ou webshell

## Qualification
1. Commande exécutable dans paramètre HTTP ou body multipart -> TP probable
2. Sortie de commande dans la réponse -> `True_Positive / Critical`
3. `PBQ1 score >= 85` + signes de post-exploitation -> blocage immédiat
4. Payload tronqué ou simple fuzzing sans exécution -> `Requires_Human`

## Faux positifs possibles
- Documentation interne affichant des exemples shell
- Healthcheck transportant une commande simulée depuis IP interne

## Décision
| Condition | Status | Severity | Action |
|-----------|--------|----------|--------|
| Exécution confirmée | True_Positive | Critical | block |
| Tentative crédible sans preuve d'exécution | True_Positive | High | alert/block |
| Exemple bénin ou IP dev interne | False_Positive | Low | observe |
| Contexte incomplet | Requires_Human | Medium | escalate |

## Références
- MITRE ATT&CK T1059
- [[SOP_CommandInjection]]
- [[SOP_WebShell]]
