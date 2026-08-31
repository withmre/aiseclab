---
type: sop
threat: Scanners Légitimes (Faux Positifs)
severity_default: Low
tags: [faux-positif, scanner, googlebot, shodan, censys, monitoring]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Scanners Légitimes — Qualification Faux Positifs

## Moteurs de Recherche Connus

| Bot | User-Agent partiel | Vérification DNS |
|-----|--------------------|-----------------|
| Googlebot | `Googlebot` | PTR → `*.googlebot.com` |
| Bingbot | `bingbot` | PTR → `*.search.msn.com` |
| DuckDuckBot | `DuckDuckBot` | - |
| Baiduspider | `Baiduspider` | PTR → `*.baidu.com` |
| YandexBot | `YandexBot` | PTR → `*.yandex.net` |

**Comportement attendu** : GET uniquement, URLs normalisées, fréquence < 1 req/2s, respect `robots.txt`.

## Scanners de Sécurité Légitimes

| Outil | Signature UA / IP | Criticité |
|-------|-------------------|----------|
| Shodan | UA: `Shodan`, plages IPs connues | FP si routes standard |
| Censys | UA: `CensysInspect`, `162.142.125.0/24` | FP si routes standard |
| Qualys SSL Labs | UA: `SSL Labs` | FP toujours |
| SecurityTrails | UA: `SecurityTrails` | FP toujours |
| Rapid7 Project Sonar | UA: `Rapid7` | FP toujours |

## Outils de Monitoring / Uptime

| Outil | Signature |
|-------|-----------|
| UptimeRobot | UA: `UptimeRobot` |
| Pingdom | UA: `Pingdom` |
| StatusCake | UA: `StatusCake` |
| Cloudflare Health | IPs `103.21.244.0/22`, `103.22.200.0/22` |
| Datadog Synthetics | UA: `Datadog Agent` |

## Procédure de Qualification FP

1. **UA whitelist** : présent dans les tableaux ci-dessus → FP haute confiance
2. **DNS reverse** : PTR valide correspondant au bot déclaré → FP confirmé
3. **AbuseIPDB ≤ 5** + ports Shodan standard (80/443 only) → FP
4. **Routes accédées** : si `/admin`, `/.env`, `/api/keys` → escalader même pour bot légitime
5. **Volume** : > 200 req/h depuis même IP légitime → Requires_Human

## Critères de TP malgré UA légitime
- Accès à des routes sensibles (`.env`, `/.git/config`, `/backup`)
- Volume anormalement élevé (> 500 req/10min)
- UA légitime mais IP inconnue des plages officielles

## Score de Risque

| Condition | Status | Severity |
|-----------|--------|---------|
| Googlebot/Bingbot vérifiés DNS | False_Positive | Low |
| Scanner sécurité sur routes standard | False_Positive | Low |
| Scanner connu sur routes sensibles | True_Positive | Medium |
| UA légitime + IP non-officielle | Requires_Human | Medium |

## Références
- Google : https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot
- Shodan IP ranges : https://www.shodan.io/
- Censys : https://search.censys.io/
