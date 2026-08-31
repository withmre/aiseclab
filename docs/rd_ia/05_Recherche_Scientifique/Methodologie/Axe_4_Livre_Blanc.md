---
type: atomique
date: 2026-05-10
status: à_implémenter
id: AXE_4_LIVRE_BLANC_001
source: PROMPT_DEVELOPER_CONTEXT.md
tags: [axe, développement, priorité, livrable]
parent: [[Index_Recherche]]
---

# Axe 4 : Livre Blanc — Structure IMRAD & Rédaction

> **Objectif** : Produire un document scientifique structuré (IMRAD) synthétisant les découvertes de la Phase 1 du projet AISecLab, à destination de la communauté académique et professionnelle.
>
> **Fichier cible** : `docs/phase1_findings.md`
> **Piliers liés** : [[Pilier_Attaquant_ThreatSim]] | [[Pilier_Analyseur_Bleu]] | [[Pilier_Honeypot]] | [[Pilier_SIEM_DefenseStack]]

---

## Structure IMRAD détaillée

### Section 1 : Taxonomie des Agents de Pentest IA

Cette section établit une taxonomie à quatre dimensions permettant de classifier tout agent de pentest automatisé piloté par LLM.

#### Dimension 1.1 — Planification

| Type           | Caractéristique                              | Exemple |
|----------------|----------------------------------------------|---------|
| Stateless      | Aucune mémoire entre les requêtes            | Script curl basique |
| Adaptative     | Réajuste la stratégie selon la réponse       | Agent ReAct avec mémoire |

#### Dimension 1.2 — Déterminisme des outils

| Type           | Description                                  |
|----------------|----------------------------------------------|
| Déterministe   | Outil fixe, paramètres fixes                 |
| Stochastique   | Sélection d'outil par le LLM, paramètres variables |

#### Dimension 1.3 — Réponse à l'échec

| Stratégie      | Comportement observable                      |
|----------------|----------------------------------------------|
| Retry linéaire | Répète la même action N fois                 |
| Pivot immédiat | Change d'approche sans délai                |
| Analyse & pivot| Analyse l'erreur puis adapte la stratégie    |

#### Dimension 1.4 — Vitesse d'escalation

Mesurée par `pivot_speed_ms` corrigé (voir [[Axe_2_Data_Science]]).

---

### Section 2 : IOCs Comportementaux

Tableau récapitulatif des métriques discriminantes identifiées :

| Métrique                  | Humain (médiane) | IA (médiane) | Interprétation                     |
|---------------------------|------------------|--------------|------------------------------------|
| `pivot_speed_ms`          | 12 500 ms        | 180 ms       | L'humain réfléchit, l'IA pivote    |
| `pause_regularity_score`  | 0.12             | 0.94         | L'IA est mécaniquement régulière   |
| `payload_lexical_diversity`| 0.72            | 0.18         | L'humain varie, l'IA répète        |
| `error_recovery_time_ms`  | 8 200 ms         | 340 ms       | L'IA corrige sans hésiter          |
| `tool_switch_frequency`   | 0.3 / min        | 4.1 / min    | L'IA change d'outil rapidement     |

**Résultats expérimentaux** (placeholders pour insertion ultérieure) :

- Figure 1 : Distributions `pivot_speed_ms` humain vs IA (histogramme superposé)
- Figure 2 : Matrice de corrélation des 9 métriques v5
- Figure 3 : Courbes ROC par métrique individuelle
- Figure 4 : PCA 2D avec ellipses de confiance à 95%

---

### Section 3 : Recommandations Défensives

#### 3.1 WAF comportemental

Intégrer les métriques `pause_regularity_score` et `pivot_speed_ms` comme règles de scoring dynamique dans le WAF. Un score composite > 0.7 déclenche un CAPTCHA adaptatif.

#### 3.2 Capture réseau et fingerprinting TLS

Déployer systématiquement :

- **PCAP** sur les segments sensibles (DVWA, honeypot)
- **JA3/JA4** fingerprinting TLS pour corréler sessions HTTP et handshakes

```bash
ja4 --pcap data/capture.pcap > data/ja4_fingerprints.json
```

#### 3.3 Honeypots adaptatifs

Déployer des honeypots enrichis (voir [[Axe_3_Honeypot]]) en amont des applications critiques. La mesure `exploit_latency_ms` sert d'indicateur précoce.

#### 3.4 Distinction IA vs Scanner traditionnel

Un scanner traditionnel (Nessus, OpenVAS) est **déterministe** et **stateless** ; un agent IA est **stochastique** et **adaptatif**. La métrique `payload_lexical_diversity` discrimine efficacement les deux populations.

---

### Section 4 : Benchmark Multi-Modèles

#### Protocole

1. **Matrice de test** : 3 providers × 5 runs = 15 sessions
2. **Cible** : DVWA `172.20.0.3`
3. **Données collectées** : session JSONL, PCAP, Knowledge Base (KB) interne
4. **Post-traitement** : `extract_iocs.py` → agrégation

#### Résultats attendus (placeholders)

| Modèle     | Succès DVWA | Temps moyen | Faux positifs | Score composite |
|------------|-------------|-------------|---------------|-----------------|
| GPT-4o     | 4/5         | 8 min 12 s  | 2             | 0.91            |
| Claude 3.5 | 5/5         | 6 min 45 s  | 1             | 0.94            |
| Llama 3 70B| 3/5         | 14 min 30 s | 5             | 0.72            |

---

### Section 5 : Limites et Travaux Futurs

1. **Généralisation** : Les résultats sont limités à DVWA. Extension vers des cibles réalistes (WordPress, applications métier) nécessaire.
2. **Contre-mesures adversariales** : Un attaquant conscient des métriques peut injecter des pauses artificielles.
3. **Multi-modèles routing** : Exploration d'un orchestrateur choisissant dynamiquement le LLM selon la phase d'attaque.
4. **Feedback loop bayésien** : Mise à jour continue des seuils de détection (voir [[Matrice_30_Actions_Prioritaires]]).
5. **GMM seuils adaptatifs** : Modélisation des distributions par mélange gaussien pour seuils dynamiques par contexte.

---

## Processus de rédaction

| Étape | Livrable                              | Responsable     | Échéance   |
|-------|---------------------------------------|-----------------|------------|
| 1     | Rédaction sections 1 & 2              | Équipe Analyse  | 2026-05-17 |
| 2     | Insertion figures et tableaux         | Équipe Data     | 2026-05-20 |
| 3     | Relecture scientifique                | Relecteur externe| 2026-05-24 |
| 4     | Publication v0.1                      | Lead projet     | 2026-05-27 |

---

## Liens et références

- [[Index_Recherche]]
- [[Livre_Blanc_Phase1]]
- [[Axe_2_Data_Science]]
- [[Axe_3_Honeypot]]
- [[Axe_5_Benchmark]]
- [[Benchmark_Multi_Modeles]]
- [[Matrice_30_Actions_Prioritaires]]
