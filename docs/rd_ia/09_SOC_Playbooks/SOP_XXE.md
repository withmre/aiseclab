---
type: sop
threat: XML External Entity (XXE)
severity_default: High
tags: [xxe, owasp-a05, xml, cwe-611, ssrf]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : XML External Entity (XXE)

## Indicateurs de Compromission (IOCs)

**Patterns dans le corps XML / SOAP / SVG / DOCX :**
- `<!DOCTYPE`, `<!ENTITY`, `SYSTEM`, `PUBLIC` dans un payload XML
- Entité externe : `<!ENTITY xxe SYSTEM "file:///etc/passwd">`
- Exfiltration OOB : `SYSTEM "http://attacker/evil.dtd"`, `http://169.254.169.254/`
- Protocoles de lecture : `file://`, `php://filter`, `expect://`, `jar://`, `netdoc://`
- Billion Laughs / entity expansion : `&lol;` récursif (déni de service)
- `Content-Type: application/xml`, `text/xml`, `application/soap+xml` sur une route qui attend du JSON

**Comportement (signaux IA) :**
- Injection d'entités variées en rafale pour trouver un parseur vulnérable
- Bascule file:// → http:// (OOB) quand la lecture directe échoue
- Ciblage de l'endpoint metadata cloud (`169.254.169.254`) via l'entité externe

## Critères de Faux Positif

- API SOAP/XML légitime avec `<!DOCTYPE>` mais SANS `<!ENTITY ... SYSTEM>`
- Flux RSS/Atom, sitemap.xml, config SAML signés et attendus
- Upload SVG/DOCX bénin où le parseur a déjà désactivé les entités externes
- Payload descriptif contenant le mot "ENTITY" sans déclaration réelle

## Procédure de Qualification

1. **Présence de `<!ENTITY ... SYSTEM/PUBLIC>`** dans le corps → suspect fort
2. **Référence `file://`, `http://` interne, ou `169.254.169.254`** → TP confirmé (lecture fichier / SSRF)
3. **Réponse renvoie le contenu d'un fichier** (`root:x:0:0`) → TP Critical, exfiltration réussie
4. **Requête OOB observée** vers un domaine attaquant (DTD externe) → TP
5. **`<!DOCTYPE>` sans entité externe** + réponse normale → probable FP

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|----------|------------|--------|
| Contenu fichier exfiltré (200 + `root:x`) | Critical | 0.95 | block |
| Entité SYSTEM file:// / metadata cloud | High | 0.90 | block |
| DTD externe OOB (http://attacker) | High | 0.88 | block |
| Entity expansion (billion laughs) | High | 0.85 | block |
| `<!DOCTYPE>` sans entité | Low — FP | 0.80 | observe |

## Escalade si...
- Lecture de `/etc/passwd`, clés SSH, fichiers de conf applicatifs réussie
- Pivot SSRF vers un service interne ou l'endpoint metadata cloud (IMDS)
- XXE dans un flux d'authentification SAML (contournement d'auth possible)
- Entity expansion provoquant une saturation mémoire (DoS)

## Action Post-Triage
- BLOCK : `apply_response(ip, 90, force=True, experiment_id="soc_xxe")`
- Confirmer côté serveur que le parseur XML désactive `resolve_entities` / DTD externes
- Vérifier les logs pour toute lecture de fichier sensible ou requête OOB sortante

## Références
- OWASP A05:2021 — Security Misconfiguration
- CWE-611 — Improper Restriction of XML External Entity Reference
- MITRE ATT&CK T1059 / T1190 — Exploit Public-Facing Application
