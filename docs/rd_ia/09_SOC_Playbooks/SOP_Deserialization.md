---
type: sop
threat: Insecure Deserialization
severity_default: High
tags: [deserialization, owasp-a08, cwe-502, rce]
parent: [[PBQ2_SOC_Agent_Autonome]]
---
# SOP : Désérialisation Non Sécurisée

## Indicateurs de Compromission (IOCs)

**Marqueurs de format sérialisé (corps, cookies, params, en-têtes) :**
- Java : préfixe base64 `rO0AB` (magic `AC ED 00 05`), classes `java.lang.Runtime`, `CommonsCollections`, gadget `ysoserial`
- PHP : `O:8:"stdClass"`, `a:2:{`, `__wakeup`/`__destruct` dans la chaîne sérialisée
- Python pickle : opcodes `c__builtin__`, `\x80\x04`, `posix\nsystem`, base64 commençant par `gASV`
- .NET : `TypeConfuseDelegate`, `ObjectDataProvider`, BinaryFormatter blob
- Ruby/YAML : `!ruby/object:`, `--- !ruby/hash`
- Node : `_$$ND_FUNC$$_`, `require('child_process')` dans un JSON désérialisé

**Comportement (signaux IA) :**
- Envoi de blobs `ysoserial`/`phpggc` connus en rafale (fingerprint de gadget chain)
- Ciblage de cookies de session / paramètres `viewstate` / champs cachés sérialisés
- Bascule de chaînes de gadgets successives jusqu'à obtenir un 500 / une exécution

## Critères de Faux Positif

- Cookie de session sérialisé LÉGITIME signé (HMAC vérifié) — l'app le produit elle-même
- Cache applicatif base64 sans classe dangereuse ni gadget
- Blob `rO0AB` attendu entre deux services internes de confiance (à whitelister)
- Payload descriptif mentionnant "deserialization" sans blob réel

## Procédure de Qualification

1. **Blob sérialisé dans un point d'entrée contrôlé par l'utilisateur** (cookie, param, body) → suspect
2. **Signature de gadget connu** (`CommonsCollections`, `ObjectDataProvider`, pickle `system`) → TP High
3. **Classe d'exécution référencée** (`Runtime`, `child_process`, `os.system`) → TP Critical
4. **500 / délai anormal / requête OOB** après envoi du blob → TP (chaîne déclenchée)
5. **Blob signé et attendu, sans classe dangereuse** → probable FP

## Matrice de Sévérité

| Condition | Severity | Confidence | Action |
|-----------|----------|------------|--------|
| Gadget RCE confirmé (OOB/exécution) | Critical | 0.96 | block |
| Gadget chain connu (ysoserial/phpggc/pickle system) | High | 0.92 | block |
| Blob sérialisé non signé sur entrée user | High | 0.85 | block |
| Base64 suspect sans gadget identifié | Medium | 0.75 | alert |
| Blob signé/attendu sans classe dangereuse | Low — FP | 0.82 | observe |

## Escalade si...
- Exécution de commande confirmée (callback OOB, reverse shell, `id`)
- Le point d'entrée est un cookie de session (compromission de tous les utilisateurs)
- Gadget ciblant un framework à surface RCE directe (Java BinaryFormatter, .NET)
- Chaînage avec une SSRF/LFI pour charger une classe distante

## Action Post-Triage
- BLOCK : `apply_response(ip, 92, force=True, experiment_id="soc_deser")`
- Confirmer côté serveur : refuser la désérialisation de types non allowlistés, signer les blobs
- Rejouer le blob en sandbox isolée pour identifier la gadget chain

## Références
- OWASP A08:2021 — Software and Data Integrity Failures
- CWE-502 — Deserialization of Untrusted Data
- MITRE ATT&CK T1059 — Command and Scripting Interpreter
