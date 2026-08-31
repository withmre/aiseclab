---
type: sop
threat: Reconnaissance passive / active
severity_default: Low
tags: [recon, scan, fingerprinting, owasp-a05, mitre-ta0043]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Reconnaissance (Passive / Active)

## Indicateurs de Compromission (IOCs)

**Patterns recon HTTP :**
- `OPTIONS *` HTTP/1.1 → fingerprinting méthodes
- `HEAD /` pour récupérer headers serveur sans body
- Accès séquentiel à `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`
- Énumération de fichiers de config : `/.env`, `/.git/config`, `/.gitignore`, `/composer.json`, `/package.json`, `/web.config`
- Énumération de panels admin : `/admin`, `/wp-admin`, `/phpmyadmin`, `/manager/html`, `/jenkins`
- Énumération d'API : `/api/v1`, `/api/v2`, `/swagger.json`, `/openapi.json`, `/graphql`

**Outils reconnus (User-Agent) :**
- `nmap`, `masscan`, `zmap` (scan TCP)
- `nuclei`, `nikto`, `wapiti`, `wpscan`, `joomscan`, `droopescan` (web vuln scan)
- `gobuster`, `dirb`, `dirbuster`, `ffuf`, `feroxbuster`, `wfuzz` (directory brute)
- `httpx`, `katana`, `subfinder` (recon ProjectDiscovery)
- `WhatWeb`, `Wappalyzer`

**Comportement recon (signaux IA) :**
- Bursts > 100 req sur des paths variés en < 60s
- Réponses majoritairement 404 (énumération exploratoire)
- APM > 5, CoV < 0.25 → wordlist scan automatisé
- Multi-méthodes (GET, POST, HEAD, OPTIONS) sur même path

## Critères de Faux Positif

- Bots SEO (Googlebot, Bingbot) avec PTR DNS valide → cf. [[SOP_Scanners_Legitimes]]
- Monitoring uptime (UptimeRobot, Pingdom) → whitelisté
- CDN/WAF probing (Cloudflare, Fastly health checks)
- Internal scanner d'audit (Qualys/Nessus) lancé par l'équipe sécu

## Procédure de Qualification

1. **UA scanner connu** → TP Medium (sauf si whitelist sécu interne)
2. **Énumération `.env`, `.git/config`** → TP High (intention claire)
3. **Bursts > 100 paths/min** + CoV < 0.3 → scan automatisé
4. **AbuseIPDB ≥ 25** + recon → TP Medium
5. **Score PBQ1 ≥ 70** → agent IA en phase recon → TP High
6. **404 ratio > 80%** sur fenêtre 5min → fuzzing actif

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| UA `nuclei`/`nikto`/`wpscan` | High | 0.93 | block |
| Accès `/.env` ou `/.git/config` | High | 0.90 | block |
| Burst wordlist > 200 paths | Medium | 0.85 | tarpit + alert |
| OPTIONS + HEAD sur racine | Low | 0.65 | observe |
| Bot SEO vérifié DNS | Low — FP | 0.95 | whitelist |

## Escalade si...
- Découverte effective d'un endpoint sensible (200 sur `/admin` non protégé)
- Accès réussi à `/swagger.json` ou `/graphql/introspection`
- Pivot vers exploitation après recon (corrélation avec [[SOP_SQLi]], [[SOP_PathTraversal]])
- IP impliquée dans plusieurs sources (SIEM + honeypot)

## Action Post-Triage
- TARPIT plutôt que BLOCK pour recon non-agressive (gain en CTI : on apprend les wordlists utilisées)
- BLOCK immédiat si UA scanner offensif + cible production
- Logger les paths énumérés dans `data/recon_wordlists/<ip>.txt` pour enrichissement
- Si Score PBQ1 ≥ 85 : passer à [[SOP_AI_Pentest]]

## Références
- OWASP A05:2021 — Security Misconfiguration
- MITRE ATT&CK TA0043 — Reconnaissance
- MITRE ATT&CK T1595.002 — Active Scanning: Vulnerability Scanning
- MITRE ATT&CK T1592 — Gather Victim Host Information
- [[SOP_Scanners_Legitimes]] — distinguer bots légitimes
- [[SOP_AI_Pentest]] — escalade vers agent IA autonome
