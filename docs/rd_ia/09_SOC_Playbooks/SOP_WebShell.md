---
type: sop
threat: Web Shell Upload / RCE
severity_default: Critical
tags: [webshell, rce, owasp-a08, cwe-434, cwe-78]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Web Shell Upload & Remote Code Execution

## Indicateurs de Compromission (IOCs)

**Upload patterns :**
- `multipart/form-data` POST sur `/upload`, `/admin/upload`, `/wp-admin/media-new.php`
- Extensions piégées : `.php`, `.jsp`, `.aspx`, `.phtml`, `.php5`, `.pl`, `.cgi`
- Double extension : `image.jpg.php`, `report.pdf.aspx`
- Magic bytes mismatch : Content-Type=`image/jpeg` mais body commence par `<?php`
- Null-byte bypass : `shell.php%00.jpg`

**Shells connus (signatures content) :**
- `c99`, `r57`, `b374k`, `WSO`, `China Chopper`, `weevely`, `p0wny-shell`
- Snippets : `system($_GET[`, `eval($_POST[`, `passthru($_REQUEST[`
- `shell_exec(`, `exec(`, `proc_open(`, `popen(`
- Encodage : `base64_decode(`, `gzinflate(`, `str_rot13(`
- JSP : `Runtime.getRuntime().exec(`, `<%=`
- ASPX : `<%@ Page Language="C#" %>`, `Process.Start(`

**Comportement post-upload :**
- GET sur `/uploads/shell.php?cmd=id`
- POST petite taille avec body chiffré base64
- Réponse contenant `uid=0(root)`, `whoami\nroot`, `total ` (ls -la output)

**Outils :**
- `weevely`, `Behinder`, `Godzilla`, `antsword`
- UA `antSword/`, `WebShell.client`

## Critères de Faux Positif

- Upload légitime de PDF/image par utilisateur authentifié
- API Webhook recevant du JSON sans exécution
- Upload de plugin dans WordPress par admin réel (rare mais à vérifier)
- Tests CI/CD qui uploadent des assets statiques

## Procédure de Qualification

1. **Détecter upload de fichier à extension exécutable** → TP très probable
2. **Magic bytes ≠ Content-Type déclaré** → tentative de bypass
3. **POST puis GET immédiat sur même path avec `?cmd=` ou `?c=`** → exploitation
4. **Réponse contient `uid=` ou sortie commande shell** → compromission confirmée
5. **UA `antSword` / `Behinder`** → TP Critical immédiat
6. **Score PBQ1 ≥ 80** + upload suspect → escalade IR

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| UA client webshell connu | Critical | 0.99 | block + IR |
| Upload `.php` + GET `?cmd=` | Critical | 0.97 | block + IR |
| Magic bytes mismatch + extension exec | Critical | 0.95 | block + IR |
| Réponse contient `uid=0` ou `root` | Critical | 0.99 | block + IR + isolate |
| Double extension `.jpg.php` | High | 0.92 | block |
| Upload légitime authentifié | Low — FP | 0.85 | observe |

## Escalade Immédiate (IR — Incident Response)

**Toujours déclencher IR si web shell confirmé :**
1. Isoler le serveur (couper le port public via firewall)
2. Snapshot disque + mémoire (`memdump`, `dd`)
3. Identifier le fichier shell (`find / -newer /tmp/marker -name "*.php"`)
4. Lister tous les processus enfants du worker web
5. Pivoter sur les logs auth pour vérifier persistance (cron, ssh keys, sudoers)
6. Reset toutes les credentials du serveur compromis

## Action Post-Triage
- BLOCK immédiat : `apply_response(ip, 100, force=True, experiment_id="soc_webshell")`
- Notification Discord severity=critical. Attention : `critical` porte le **même
  cooldown d'une heure** que `warning` (`_COOLDOWN_BY_SEVERITY`,
  `defensestack/alerting.py`), il n'est pas exempté. Utiliser une clé d'alerte
  distincte par IP ou par incident, sinon un second webshell dans l'heure est
  avalé par la déduplication.
- Snapshot complet de la requête + réponse dans `data/incidents/webshell_<ip>_<ts>/`
- Push event vers SIEM principal pour corrélation cross-service

## Références
- OWASP A08:2021 — Software and Data Integrity Failures
- CWE-434 — Unrestricted Upload of File with Dangerous Type
- CWE-78 — OS Command Injection
- MITRE ATT&CK T1505.003 — Server Software Component: Web Shell
- [[SOP_AI_Pentest]] — bot LLM peut chaîner upload + exécution
