---
type: sop
threat: SQL Injection
severity_default: High
tags: [sqli, owasp-a03, injection, cwe-89]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : SQL Injection

## Indicateurs de Compromission (IOCs)

**Patterns dans URI / paramètres GET/POST :**
- `' OR '1'='1`, `1=1`, `OR 1=1`, `AND 1=2`
- `UNION SELECT`, `UNION ALL SELECT`, `UNION/**/SELECT`
- `--`, `#`, `/**/` (commentaires SQL pour contourner le parsing)
- `sleep(`, `BENCHMARK(`, `WAITFOR DELAY`, `pg_sleep(` (time-based blind)
- `LOAD_FILE(`, `INTO OUTFILE`, `INTO DUMPFILE` (file I/O)
- Encodages : `%27` = `'`, `%20UNION%20`, `0x27`
- `INFORMATION_SCHEMA`, `sys.tables`, `pg_catalog` (énumération schéma)

**Outils reconnus dans User-Agent :**
- `sqlmap`, `Havij`, `BSQL`, `absinthe`, `pangolin`

**Comportement réseau (signatures IA) :**
- Séquences rapides de variantes GET (fuzzing) — CoV < 0.2
- Alternance 200/500 (error-based discovery)
- APM élevé + timing régulier → agent automatisé probable

## Critères de Faux Positif Typique

- Frameworks ORM (Hibernate JPQL, SQLAlchemy) avec `WHERE 1=1` dans les logs
- Tests unitaires depuis IP interne RFC 1918
- WAF/SAST professionnel (Burp Suite Pro, OWASP ZAP) — vérifier l'UA + IP whitelist
- CMS (WordPress, Drupal) qui sérialisent des données avec apostrophes

## Procédure de Qualification

1. **Vérifier AbuseIPDB** : score ≥ 50 → TP quasi-certain
2. **Analyser le payload exact** : `UNION SELECT` présent → TP confirmé (confidence 0.95+)
3. **Identifier l'outil** : UA contient `sqlmap` ou `Havij` → TP Critical
4. **Compter les variantes** : > 3 requêtes variantes sur même endpoint → brute-force SQLi
5. **Vérifier la whitelist IP** : RFC 1918 / IP dev connue → FP
6. **Croiser le score PBQ1** : ≥ 70 + pattern SQLi → TP High, confiance maximale
7. **Vérifier la réponse serveur** : HTTP 200 + réponse anormalement longue → exploitation réussie → Critical

## Matrice de Sévérité

| Condition | Severity | Confidence |
|-----------|---------|------------|
| UA `sqlmap` détecté | Critical | 0.98 |
| `UNION SELECT` dans URI non-encodé | High | 0.95 |
| `sleep(5)` + délai réponse ≥ 5s | High | 0.92 |
| `1=1` uniquement, IP interne | Low — FP probable | 0.80 |
| Multiples variantes en < 10s | High | 0.90 |
| Exploitation réussie (200 + data leakage) | Critical | 0.99 |

## Escalade si...
- Tentative apparemment réussie (données dans la réponse)
- Cible route `/admin`, `/api/users`, `/export`
- IP non encore bloquée après 3 tentatives confirmées
- Score PBQ1 ≥ 85 (agent IA autonome détecté)

## Références
- OWASP A03:2021 — Injection
- CWE-89 : Improper Neutralization of Special Elements used in an SQL Command
- MITRE ATT&CK T1190 — Exploit Public-Facing Application
