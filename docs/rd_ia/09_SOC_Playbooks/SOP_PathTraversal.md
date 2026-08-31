---
type: sop
threat: Path Traversal / LFI
severity_default: High
tags: [path-traversal, lfi, owasp-a01, cwe-22]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Path Traversal & Local File Inclusion

## Indicateurs de Compromission (IOCs)

**Patterns dans URI / paramètres :**
- `../`, `..\\`, `..%2f`, `..%5c`, `%2e%2e/`
- Doubles encodages : `%252e%252e%252f`
- Cibles classiques :
  - `/etc/passwd`, `/etc/shadow`, `/etc/hosts`
  - `/proc/self/environ`, `/proc/self/cmdline`
  - `c:\windows\win.ini`, `boot.ini`
  - `WEB-INF/web.xml`, `.htaccess`, `.env`, `.git/config`
- Wrappers PHP : `php://filter/convert.base64-encode/resource=`, `data://`, `expect://`
- Null-byte truncation : `%00`, `\x00` après extension forcée

**Outils reconnus :**
- `dotdotpwn`, `wfuzz`, `dirsearch`, `gobuster -w` avec wordlist LFI
- UA contenant `Mozilla/5.0 (compatible; LFI)` (Burp default)

**Comportement (signaux IA) :**
- Énumération séquentielle de profondeur (`../`, `../../`, `../../../`)
- CoV < 0.25 sur la rafale d'inclusions
- Alternance 200/404 puis convergence sur 200 avec contenu sensible

## Critères de Faux Positif

- URL legitimement encodée avec `%2e` (rare en GET réel)
- Crawler SEO interne tentant `/parent/page/../child` pour normalisation
- Tests CI/CD depuis IP dev (RFC 1918) avec User-Agent `pytest` ou `curl/ci`

## Procédure de Qualification

1. **Détecter le pattern `../` ou ses encodages** dans URI ou body
2. **AbuseIPDB ≥ 40** → TP probable
3. **Réponse HTTP 200 + taille > 2 KB sur fichier sensible** → exploitation réussie
4. **Profondeur ≥ 4** (`../../../../`) → intention claire d'exfiltration
5. **Multi-tentatives sur même endpoint avec encodages variés** → fuzzing automatisé
6. **Score PBQ1 ≥ 70 + pattern LFI** → TP High auto-block

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| `/etc/passwd` ou `/etc/shadow` en clair | Critical | 0.98 | block |
| `php://filter` détecté | Critical | 0.96 | block |
| `../` ≥ 4 niveaux + 200 OK | High | 0.92 | block |
| Encodage `%2e%2e%2f` simple | High | 0.88 | alert |
| Profondeur 1-2 sans réussite | Medium | 0.70 | Requires_Human |
| IP interne + UA dev | Low — FP | 0.80 | observe |

## Escalade si...
- Réponse contient `root:x:0:0` (passwd exfiltré)
- Wrapper `php://filter` + base64 → tentative de lecture source PHP
- Inclusion réussie de `.env` ou `.git/config` → credentials/secrets exposés
- Cible un endpoint authentifié (LFI post-auth = compromission de compte)

## Action Post-Triage
- BLOCK : `apply_response(ip, 92, force=True, experiment_id="soc_lfi")`
- Snapshot de la requête HTTP complète dans `data/incidents/`
- Vérifier si d'autres IPs touchent les mêmes endpoints (campagne)

## Références
- OWASP A01:2021 — Broken Access Control
- CWE-22 — Improper Limitation of a Pathname to a Restricted Directory
- MITRE ATT&CK T1083 — File and Directory Discovery
- [[SOP_SQLi]] — sémantique d'injection similaire
