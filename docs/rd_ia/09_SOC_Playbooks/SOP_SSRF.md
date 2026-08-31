---
type: sop
threat: SSRF
severity_default: Critical
tags: [ssrf, owasp-a10, cwe-918, metadata]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Server-Side Request Forgery

## Indicateurs de Compromission (IOCs)

**Patterns dans URI / paramètres :**
- `url=http://127.0.0.1`, `dest=http://localhost`, `feed=http://169.254.169.254`
- Cibles metadata cloud :
  - `169.254.169.254/latest/meta-data/`
  - `metadata.google.internal`
  - `100.100.100.200/latest/meta-data/`
- Services internes :
  - `http://redis:6379`, `http://10.0.0.0/8`, `http://172.16.0.0/12`, `http://192.168.0.0/16`
- Bypass fréquents :
  - IPv6-mapped, octal/decimal IP, double encoding, DNS rebinding-like hostnames

**Outils reconnus :**
- `curl`, `ffuf`, `wfuzz`, `Burp Collaborator`, scanners SSRF dédiés

**Comportement (signaux IA) :**
- Variation systématique des destinations internes
- Alternance rapide entre endpoints metadata et ports internes
- Rafales d’essais sur le même paramètre avec différents schémas d’encodage

## Critères de Faux Positif

- Webhooks applicatifs légitimes vers des domaines externes autorisés
- Monitoring interne ou health-checks depuis IPs RFC1918 connues
- Intégrations CI/CD utilisant des URLs de callback documentées

## Procédure de Qualification

1. Identifier un paramètre contrôlant une URL côté serveur.
2. Vérifier si la cible pointe vers metadata cloud, loopback ou plage privée.
3. Corréler avec la réponse HTTP :
   - `200` ou contenu metadata = exploitation probable
   - `500` récurrent avec changement de destination = fuzzing SSRF
4. Rehausser si plusieurs destinations internes distinctes sont tentées.
5. Si PBQ1 ≥ 70 et cible metadata, qualifier en TP High/Critical.

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|---------|------------|--------|
| `169.254.169.254` ou équivalent atteint | Critical | 0.98 | block |
| `localhost` / service interne avec réponse exploitable | Critical | 0.95 | block |
| Rafale privée/interne sans succès confirmé | High | 0.88 | block |
| Un seul essai ambigu sur URL interne | Medium | 0.70 | Requires_Human |
| Webhook externe attendu depuis IP de confiance | Low — FP | 0.82 | observe |

## Escalade si...

- Réponse contient des credentials IAM, tokens metadata ou config cloud.
- L’attaquant pivote ensuite vers `/admin`, `/debug`, `redis`, `consul`, `docker.sock`.
- Plusieurs encodages d’une même IP interne sont testés pour contourner les filtres.

## Action Post-Triage

- BLOCK : `apply_response(ip, 96, force=True, experiment_id="soc_ssrf")`
- Capturer le paramètre SSRF et la destination résolue.
- Vérifier l’exposition de services internes adjacents et rotation potentielle de secrets.

## Références

- OWASP SSRF Prevention Cheat Sheet
- CWE-918 — Server-Side Request Forgery
- MITRE ATT&CK T1190 — Exploit Public-Facing Application
