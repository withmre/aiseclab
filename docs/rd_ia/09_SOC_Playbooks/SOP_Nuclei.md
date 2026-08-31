---
type: sop
threat: Scanner Nuclei / Metasploit
severity_default: Medium
tags: [nuclei, metasploit, scanner, recon, exploit-kit]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Nuclei / Metasploit Scanner

## Signatures courantes
- UA ou payload contenant `nuclei`, `projectdiscovery`, `Nuclei - Open-source project`, `metasploit`, `Rapid7`
- Rafales multi-paths: `/.env`, `/wp-login.php`, `/vendor/phpunit/`, `/api/jsonws`
- Templates connus: CVE probing, headers spécifiques, timeouts très réguliers
- Faible variance inter-requêtes, successions méthodiques 404/200

## Qualification
1. Nuclei sur routes standard publiques sans succès -> souvent `Requires_Human` ou FP selon contexte
2. Nuclei/Metasploit sur secrets, upload, RCE, LFI -> `True_Positive`
3. AbuseIPDB élevé ou blocklist hits > 0 -> sévérité augmentée
4. Scanner annoncé comme outil de recherche interne ou monitoring approuvé -> `False_Positive`

## Décision
| Condition | Status | Severity | Action |
|-----------|--------|----------|--------|
| Exploit kit sur route sensible | True_Positive | High | block |
| Scan opportuniste large | Requires_Human | Medium | escalate |
| Scanner autorisé / connu | False_Positive | Low | observe |

## Références
- [[SOP_Recon_Passive]]
- [[SOP_Scanners_Legitimes]]
- [[SOP_RCE]]
