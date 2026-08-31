---
type: sop
threat: Local File Inclusion
severity_default: High
tags: [lfi, file-read, php-wrapper, secrets]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Local File Inclusion

## IOCs forts
- `php://filter`, `data://`, `zip://`, `phar://`, `expect://`
- Fichiers ciblés : `.env`, `.git/config`, `wp-config.php`, `/proc/self/environ`, `/etc/passwd`
- Encodages multiples `%252e%252e%252f` ou null-byte `%00`
- Réponse contenant secrets, variables d'environnement ou base64 PHP

## Qualification
1. Wrapper PHP ou lecture de fichier sensible -> `True_Positive`
2. Réponse 200 avec contenu lisible -> `Critical`
3. Plusieurs profondeurs `../` ou wrappers variés -> automatisation probable
4. Si le pattern est un simple chemin normalisé sans cible sensible -> vérifier `SOP_PathTraversal`

## Faux positifs possibles
- Tests internes de sécurité depuis IP RFC1918
- URL normalisée contenant `../` sans lecture effective

## Décision
| Condition | Status | Severity | Action |
|-----------|--------|----------|--------|
| `.env` / `wp-config.php` exfiltré | True_Positive | Critical | block |
| Wrapper PHP détecté | True_Positive | Critical | block |
| Traversal simple sans preuve | Requires_Human | Medium | escalate |
| Test dev interne vérifié | False_Positive | Low | observe |

## Références
- [[SOP_PathTraversal]]
- CWE-98 / CWE-22
