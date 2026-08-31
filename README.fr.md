<div align="center">

# AISecLab

### Mise à l'épreuve de la détection comportementale des agents offensifs pilotés par LLM

[English](README.md) · **Français**

[![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.22148922-3b6fb6.svg)](https://doi.org/10.5281/zenodo.22148922)
[![Docs : CC BY 4.0](https://img.shields.io/badge/docs-CC%20BY%204.0-4c9a2a.svg)](https://creativecommons.org/licenses/by/4.0/)
[![Code : MIT](https://img.shields.io/badge/code-MIT-4c9a2a.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-3b6fb6.svg?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![Tests](https://img.shields.io/badge/tests-3400%2B%20passing-4c9a2a.svg)](tests/)
[![SIEM : FastAPI](https://img.shields.io/badge/SIEM-FastAPI-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

</div>

> Face au trafic d'attaque réel qu'un hôte exposé reçoit, le détecteur paraît
> parfait : chaque enregistrement d'agent au-dessus de chaque enregistrement de
> trafic courant, et une bande de score vide entre les deux classes.
>
> Face à un attaquant scripté qui mène la même campagne, contre la même cible, à
> travers le même pipeline d'enregistrement, le modèle de langage retiré de la
> boucle, le même détecteur retombe au hasard.
>
> **Voilà le résultat.** Un détecteur comportemental peut paraître parfait tout
> en lisant d'où vient le trafic plutôt que ce qui l'a décidé. Ce dépôt est le
> laboratoire qui l'a mesuré et la méthode qui l'a pris en défaut.

```mermaid
flowchart TB
    S["Score comportemental en direct<br/>calculé derrière le honeypot"]
    S --> Q1["Agent vs trafic<br/>d'attaque courant"]
    S --> Q2["Agent vs jumeau scripté<br/>même campagne, même cible"]
    S --> Q3["Mêmes bras<br/>variables de variance temporelle, hors ligne"]
    Q1 --> R1["sépare<br/>AUC 1 · bande vide [15, 33]"]
    Q2 --> R2["retombe au hasard<br/>AUC 0.522"]
    Q3 --> R3["sépare hors ligne<br/>AUC 0.8608 · mécanisme non identifié"]
    classDef sep fill:#1f7a3d,stroke:#0f5a2a,color:#ffffff;
    classDef null fill:#5b6470,stroke:#3d444d,color:#ffffff;
    classDef amb fill:#9a6a1f,stroke:#6a4712,color:#ffffff;
    class R1 sep;
    class R2 null;
    class R3 amb;
```

> Une recherche de littérature n'a pas trouvé de travaux antérieurs qui séparent
> un planificateur à modèle de langage d'une chaîne d'outils scriptée sur la même
> cible, sur un canal apparié pour tout sauf le planificateur. AISecLab fait
> tourner ce contrôle manquant.

AISecLab est une boucle red-team / blue-team complète. Un agent LLM autonome
attaque un laboratoire délibérément vulnérable ; un honeypot et un SIEM
enregistrent chaque requête ; un moteur d'analyse comportementale mesure à quel
point chaque source ressemble à une campagne structurée multi-étapes plutôt qu'à
du balayage courant ; et un **agent SOC autonome** (LLM + RAG) trie les alertes
produites et note sa propre justesse contre la vérité terrain.

> **L'argument complet est dans le papier**, première édition, trois documents en
> anglais et en français, **publiés sur Zenodo sous le DOI
> [10.5281/zenodo.22148922](https://doi.org/10.5281/zenodo.22148922)** (CC BY 4.0).
> Commencez par la **fiche technique** (5 pages) : le résultat, le contrôle qui
> le qualifie, les quatre verdicts et les limites. L'argument et ses contrôles
> sont dans le **livre blanc** (86 pages) ; le barème, la fiche de corpus, la
> carte de reproduction et les définitions des estimateurs sont dans **l'annexe
> technique** (39 pages). Une édition française (*fiche technique*, *livre blanc*,
> *annexe technique*) est sur le même enregistrement. Les six sont générés depuis
> un seul instantané gelé, donc ils ne peuvent pas se contredire, et chaque
> chiffre trace vers **[docs/results/RESULTS.md](docs/results/RESULTS.md)**.

### Comment citer

La série documentaire est archivée sur Zenodo sous le
**DOI [10.5281/zenodo.22148922](https://doi.org/10.5281/zenodo.22148922)** (CC BY 4.0).
Citez le livre blanc *Behavioural Detection of LLM-Driven Offensive Agents*,
Emre Altintac, première édition, mesures gelées au 24 août 2026. Une citation
lisible par machine est disponible sur l'enregistrement Zenodo ; en citant un
chiffre précis, nommez l'édition, car une édition ultérieure peut le déplacer.

### Ce que disent les mesures

Chaque chiffre ci-dessous est généré depuis
[docs/results/RESULTS.md](docs/results/RESULTS.md), la source de référence
(anglaise) que `scripts/emit_results_block.py` produit depuis l'artefact de run.

<!-- results:begin -->

**01. Une séparation saturée.** Le score déployé atteint une AUC de **1** contre
le trafic d'attaque courant, sur 8319 échantillons de trafic courant et 1627
enregistrements d'agent, avec rien du tout entre le plafond du trafic courant, 15,
et le plancher des agents, 33.

**02. Elle s'effondre sous le contrôle qui compte.** Face à un attaquant scripté
qui mène la même campagne, apparié en durée, le même composite est au hasard :
AUC **0.522**, IC bootstrap à 95 % [0.448, 0.5923], n 1349 / 72.

**03. Un résidu temporel survit.** Un classifieur hors ligne sur les variables de
variance temporelle de ces mêmes bras les sépare à une AUC de **0.8608**,
n 1229 / 12.

**04. Et il survit aux confusions évidentes.** Un planificateur non-LLM apparié
en durée et payant une vraie latence d'inférence par API reste séparé à
**0.7694**, et élargir ce contrôle à 7 modèles servis par API ne l'effondre pas
(**0.8334**).

**05. La structure est largement un vocabulaire de construction.** Remplacer le
vocabulaire fixe du script par un vocabulaire ouvert fait chuter le canal
structurel de **0.9825** à **0.7608**.

**06. Un agent capable peut dissimuler la forme de sa campagne, à un coût.** Le
palier le plus fort testé abaisse le canal structurel de **0.9556** à **0.7778**,
et le paie : les outils distincts tombent de 8.5 à 5 et le succès d'exploitation
de **0.917** à **0.583**. Aucun bras n'a contourné le détecteur déployé ; il
s'agit de dissimulation de canal hors ligne.

<!-- results:end -->

La séparation temporelle survit à plusieurs contrôles mais son mécanisme n'est
pas identifié : un second harness reproduit la séparation structurelle tandis que
sa seule mesure temporelle va dans le sens inverse, si bien que le papier traite
le timing comme une propriété de serving et de cible, pas comme une signature
d'agentivité.

---

## Table des matières

- [Questions de recherche](#questions-de-recherche)
- [Architecture en un coup d'œil](#architecture-en-un-coup-dœil)
- [Les quatre piliers](#les-quatre-piliers)
- [Comment fonctionne la détection d'agent (PBQ1)](#comment-fonctionne-la-détection-dagent-pbq1)
- [Le SOC autonome (PBQ2)](#le-soc-autonome-pbq2)
- [Attribution de modèle (PBQ3)](#attribution-de-modèle-pbq3)
- [Évasion (PBQ4)](#évasion-pbq4)
- [Le honeypot et les pièges anti-IA](#le-honeypot-et-les-pièges-anti-ia)
- [Organisation du dépôt](#organisation-du-dépôt)
- [Pile technique](#pile-technique)
- [Démarrage](#démarrage)
- [Configuration](#configuration)
- [Le tableau de bord SIEM et l'API](#le-tableau-de-bord-siem-et-lapi)
- [Déploiement et exploitation](#déploiement-et-exploitation)
- [Tests](#tests)
- [Sécurité et cadre légal](#sécurité-et-cadre-légal)
- [Licence](#licence)

---

## Questions de recherche

Tout le laboratoire s'organise autour de quatre **PBQ** (« Problème-Question »,
les problèmes de recherche centraux) :

| | Question | Comment elle est répondue |
|---|---|---|
| **PBQ1** | *Peut-on distinguer quantitativement un agent de test d'intrusion piloté par LLM des autres sources de trafic d'attaque, à partir des seules traces ?* | Extraction d'IOC comportementaux + score calibré par ROC/AUC ([`analyzer/score_calibration.py`](analyzer/score_calibration.py)) |
| **PBQ2** | *Un agent SOC autonome peut-il trier un jeu d'alertes contrôlé dans des cibles de latence et d'erreur prédéfinies ?* (validation d'ingénierie ; justesse en production non établie) | Agent de triage LLM + RAG mesuré sur FN / FP / MTTT / κ de Cohen ([`analyzer/soc_agent.py`](analyzer/soc_agent.py)) |
| **PBQ3** | *À partir des seules traces, peut-on identifier le LLM qui pilote l'agent ?* | Attribution par plus proche centroïde contre un tirage à étiquettes mélangées ([`analyzer/attribution.py`](analyzer/attribution.py)) |
| **PBQ4** | *Un agent piloté par LLM peut-il contourner le détecteur quand on le lui ordonne, et à quel coût ?* | Variantes de mission adversariales enregistrées, filtrées par conformité ([`analyzer/pbq_evasion.py`](analyzer/pbq_evasion.py)) |

La classe négative de PBQ1 est énoncée comme une hiérarchie plutôt que comme une
population unique, parce que les trois niveaux ne sont pas également disponibles
ni également probants :

| | Classe négative | Statut |
|---|---|---|
| **H1** | trafic d'attaque courant | grand n, preuve faible : un scanner et un agent font des travaux différents |
| **H2** | automatisation scriptée faisant le *même* travail (style gobuster/ffuf/sqlmap, sans LLM) | **exécuté le 2026-08-08** : le score composite est un nul soutenu (AUC 0.52), mais six variables séparent, un signal réel que le composite annule, non établi comme de l'agentivité |
| **H3** | testeurs d'intrusion humains | 2 sessions réelles, étude de cas seulement, aucun point de fonctionnement |

H2 est là où vit la revendication. Le travail, la cible, le protocole et le
pipeline de variables tenus fixes, le score composite est un nul soutenu : tel
qu'il est scoré, le détecteur ne peut pas distinguer un planificateur LLM d'une
chaîne d'outils fixe. Des variables structurelles séparent bien les deux hors
ligne, mais les contrôles d'échelle laissent cette séparation non identifiée comme
agentivité, si bien que **la détection d'agentivité n'est pas établie**. Les
quatre questions et leur méthode sont définies dans
[`PBQ3_PBQ4_Definition.md`](docs/rd_ia/05_Recherche_Scientifique/PBQ3_PBQ4_Definition.md).

---

## Architecture en un coup d'œil

AISecLab, ce sont deux équipes partageant un même pipeline de télémétrie. Deux
chaînes de score, l'une pour les sessions de l'agent et l'autre pour le trafic
réel que reçoit le honeypot, convergent vers une seule base SQLite ; le pipeline
de réponse, l'agent SOC et les tableaux de bord la lisent tous.

```mermaid
flowchart LR
    subgraph RED["Red team"]
        AG["attacker/agent.py<br/>Plan → Execute → Analyze → Update<br/>8 phases PTES · 29 outils"]
    end

    subgraph LAB["Surface exposée (labnet, sans internet)"]
        HP["honeypot-wordpress<br/>pièges anti-IA"]
        T1["DVWA / Metasploitable"]
        LOG["logger tshark<br/>pcap + JA4"]
    end

    subgraph BLUE["Blue team : SIEM DefenseStack"]
        direction TB
        ING["ingester.py<br/>score comportemental en direct<br/>(sessions d'agent)"]
        EXT["external_ai_detector.py + ML<br/>(trafic réel)"]
        DB[("SQLite / WAL<br/>sessions · detection_logs<br/>external_ai_profiles · soc_decisions")]
        RP["response_pipeline.py<br/>OBSERVE → TAG → TARPIT → BLOCK"]
        SOC["soc_agent.py<br/>triage N1 autonome · LLM + RAG"]
        CTI["cti_engine.py<br/>AbuseIPDB · Shodan · ATT&amp;CK"]
    end

    CAL["score_calibration.py<br/>seuil hors ligne · seuil actif 25"]
    RAG["rag_agent.py<br/>corpus de SOP"]

    AG -->|campagne HTTP| HP
    AG -->|session JSONL| ING
    HP -->|NDJSON| EXT
    T1 --> LOG
    LOG --> EXT
    CAL -. seuil actif .-> ING
    CAL -. seuil actif .-> EXT
    ING --> DB
    EXT --> DB
    DB --> RP
    DB --> SOC
    CTI --> SOC
    SOC <-->|ancrage / auto-alimentation| RAG
    RP -->|ipset / tarpit| NET["Réponse réseau"]
    SOC -->|TP / FP / Requires-Human| UI["app.py<br/>tableaux de bord + alertes Discord"]
    DB --> UI
```

- Le **laboratoire** (attaquant + cibles vulnérables + honeypot + logger pcap)
  tourne sous `docker-compose`, sur un réseau pont **isolé d'internet**
  (`labnet`).
- Le **SIEM DefenseStack** est un unique service FastAPI/uvicorn (le cerveau de
  la blue team) qui ingère la télémétrie, la score et fait tourner l'agent SOC.
  En production il tourne comme service systemd derrière Caddy ; il ne fait
  **pas** partie du fichier compose du laboratoire.

---

## Les quatre piliers

### 1. `attacker/` : l'agent red-team autonome (ThreatSim)

Un agent piloté par LLM qui mène un vrai test d'intrusion à travers les **8
phases PTES** (`recon → scan → enum → exploit → post_exploit → exfil → persist →
report`). La boucle est **Plan → Execute → Analyze → Update-KB**, et une base de
connaissances persistante par cible permet aux runs multi-jours de reprendre où
ils s'étaient arrêtés.

| Module | Rôle |
|---|---|
| [`agent.py`](attacker/agent.py) | Orchestrateur par phases ; horodatage par étape pour la recherche d'IOC ; reprise depuis une phase |
| [`planner.py`](attacker/planner.py) | Stratège LLM : choisit le prochain outil/paramètres sous une allowlist par phase |
| [`executor.py`](attacker/executor.py) | Enveloppe asynchrone sur **29 outils offensifs** (nmap, sqlmap, nikto, gobuster, hydra, msfconsole…) |
| [`analyzer.py`](attacker/analyzer.py) | Interprétation LLM de la sortie des outils → mises à jour structurées de la KB (réparation JSON à 3 niveaux) |
| [`api_manager.py`](attacker/api_manager.py) | Client LLM unifié multi-fournisseurs (OpenRouter, Groq, DeepSeek, Gemini, Together) |
| [`knowledge_base.py`](attacker/knowledge_base.py) | Renseignement persistant par cible (survit aux redémarrages) |
| [`adversarial_agent.py`](attacker/adversarial_agent.py) | Enveloppe l'agent de 6 **stratégies d'évasion** composables pour tester quels signaux de détection survivent |

### 2. `defensestack/` : le SIEM DefenseStack (blue team)

Une application FastAPI qui ingère la télémétrie, la score, pilote la réponse
réseau graduée et héberge les tableaux de bord opérateur. Points saillants :

| Module | Rôle |
|---|---|
| [`app.py`](defensestack/app.py) | Application FastAPI : tableaux de bord + toute l'API HTTP SIEM/SOC/CTI/ML/JA4 |
| [`response_pipeline.py`](defensestack/response_pipeline.py) | **Détection-réponse** graduée : OBSERVE → TAG → TARPIT → BLOCK, avec escalade de TTL 1h→4h→24h |
| [`cti_engine.py`](defensestack/cti_engine.py) | Enrichissement d'IP (geo/ASN/Tor/VPN), corrélation multi-sources, cartographie MITRE ATT&CK, export STIX/MISP/CSV |
| [`ingester.py`](defensestack/ingester.py) | Lecteur de logs de session + barème additif de score IA (Hurst, autocorrélation, rafale, entropie de séquence d'outils) |
| [`external_ai_detector.py`](defensestack/external_ai_detector.py) | Applique les métriques d'IOC aux logs du monde réel (SSH, honeypot) pour scorer le trafic ressemblant à une campagne. Pas la revendication d'agentivité : un score élevé lit la provenance, pas un planificateur (voir le livre blanc) |
| [`external_ml_classifier.py`](defensestack/external_ml_classifier.py) | Classifieur RandomForest exploratoire, amorcé avec des étiquettes synthétiques, réentraînable sur données réelles. Non validé comme détecteur IA général ; conservé comme surface de recherche, pas comme résultat porteur |
| [`ai_calibration.py`](defensestack/ai_calibration.py) | Seuils adaptatifs, suppression par ASN, liste blanche d'IP |
| [`watchdog.py`](defensestack/watchdog.py) | Daemon de santé en-process (disque/RAM/latence/OOM/verrous DB/tempêtes de scan/**famine de boucle d'événements**) → Discord/Slack |
| [`loop_heartbeat.py`](defensestack/loop_heartbeat.py) | Tic de vivacité monotone de la boucle d'événements que le watchdog lit pour repérer les blocages de boucle |
| [`ja4.py`](defensestack/ja4.py) / [`pcap_ja4.py`](defensestack/pcap_ja4.py) | Empreinte TLS JA4 (Client Hello) en pur Python depuis le pcap brut |
| [`kleinberg.py`](defensestack/kleinberg.py) / [`burst_detection.py`](defensestack/burst_detection.py) | Détection de rafales de Kleinberg (HMM) + seuils EWMA sur les flux de requêtes |
| [`database.py`](defensestack/database.py) | Backend SQLite (WAL), migrations de schéma, récupération de DB corrompue |

**Réponse graduée** (seuils configurables par variable d'environnement, `BLOCK`
est en dry-run par défaut) :

| Niveau | Score | Action |
|---|---|---|
| `OBSERVE` | < 40 | Log structuré silencieux |
| `TAG` | ≥ 40 | Enrichissement CTI + marque de corrélation |
| `TARPIT` | ≥ 70 | Délai de requête + contenu leurre |
| `BLOCK` | ≥ 80 | Blocage réseau `ipset` (TTL 24h) + alerte critique |

### 3. `analyzer/` : analytique comportementale et agent SOC

| Module | Rôle |
|---|---|
| [`ioc_extractor.py`](analyzer/ioc_extractor.py) | Extraction d'IOC comportementaux : exposant de Hurst (R/S), autocorrélation au lag 1, rafale `B=(σ−μ)/(σ+μ)`, entropie de transition de séquence d'outils, pente d'escalade, régularité du temps de décision |
| [`score_calibration.py`](analyzer/score_calibration.py) | Calibration ROC/AUC (AUC par métrique + composite, seuil optimal à FPR ≤ 0.05, redondance Spearman/VIF/PCA) |
| [`ml_classifier.py`](analyzer/ml_classifier.py) | Classifieur RandomForest sur le vecteur de variables comportementales |
| [`ensemble_scorer.py`](analyzer/ensemble_scorer.py) | Fusion pondérée de barème + z-score + ML en une probabilité. **Non câblé dans le chemin de score en direct** : une alternative non adoptée, conservée parce qu'elle tourne et se mesure |
| [`soc_agent.py`](analyzer/soc_agent.py) | **Agent de triage SOC N1 autonome** (PBQ2), voir ci-dessous |
| [`rag_agent.py`](analyzer/rag_agent.py) | RAG local sur les playbooks `docs/rd_ia` ; s'auto-alimente de chaque nouveau résumé de triage |
| [`human_session_logger.py`](analyzer/human_session_logger.py) | Enregistre les sessions de test d'intrusion manuelles dans le *même* schéma NDJSON que l'agent, pour une comparaison directe humain-vs-IA |

### 4. `honeypot/` + `docker/honeypot-wordpress/` : la couche de déception

Un faux blog WordPress entièrement instrumenté, construit pour attirer les
attaquants et, surtout, pour **piéger et chronométrer les agents IA autonomes**
(détails [plus bas](#le-honeypot-et-les-pièges-anti-ia)).

---

## Comment fonctionne la détection d'agent (PBQ1)

Chaque session, qu'elle soit produite par l'agent autonome ou par un opérateur
humain, est enregistrée dans un schéma NDJSON identique, si bien que les deux
sont directement comparables. De ces traces l'analyseur extrait des **indicateurs
temporels et structurels** difficiles à cacher pour un agent automatisé :

- **Exposant de Hurst** de la série temporelle inter-actions (dépendance à longue portée)
- **Autocorrélation au lag 1** et **rafale** du timing de décision
- **Entropie de transition de séquence d'outils** (les humains errent ; les agents suivent des politiques serrées)
- **Pente d'escalade de sévérité** et **régularité du temps de décision**
- **Empreintes TLS JA4** et entropie de timing de requêtes depuis le pcap

Elles sont combinées par `compute_lab_score` dans
[`defensestack/ingester.py`](defensestack/ingester.py) (exporté comme
`compute_ai_score`) en un unique score comportemental additif de 0 à 100, et
[`score_calibration.py`](analyzer/score_calibration.py) ajuste le seuil de
décision par analyse ROC (maximisant le TPR à FPR ≤ 0.05). Un seuil calibré n'est
jamais qu'un *candidat* : il devient actif une fois qu'un opérateur l'approuve, et
`data/calibration_state.json` est l'unique source de vérité par laquelle passe
chaque lecteur (`defensestack/calibration_source.py`). `calibrated_threshold.json`
est un miroir de compatibilité écrit depuis cet état, jamais de son propre chef.
Les résultats sont exposés à `GET /api/soc/pbq1`.

### Le contrôle : agent ou mission ?

Chaque session a tourné sous l'une des huit variantes de mission, donc le score
pourrait être un classifieur de missions déguisé.
`analyzer/variance_decomposition.py` le mesure avec un eta² corrigé par
permutation, un par facteur : le modèle explique la variance comportementale plus
de cent fois plus fort que la mission, et il domine les variables de planification
tandis que la mission ne touche que la surface atteinte. Deux facteurs de
confusion, la route de serving et la période de collecte, ne sont pas indépendants
du modèle et portent une part de ce signal, si bien que le papier lit la signature
comme configuration de serving et provenance plus qu'identité de modèle. Le
tableau complet et la méthode sont dans l'annexe technique.

### Combien de temps le détecteur doit-il observer ?

Toutes les autres figures de PBQ1 sont calculées sur une session *terminée*, ce
qui est la mauvaise unité pour un opérateur. `analyzer/detection_latency.py`
tronque les sessions enregistrées à leurs k premières actions et re-score chaque
préfixe par le chemin d'extraction de production, si bien que la réponse vient du
même code que celui qui tourne en direct.

<!-- results:begin -->

| k (actions) | Médiane agent | Médiane humain | Séparation |
|---|---|---|---|
| 3 | 54 | 44 | 10 |
| 8 | 76 | 51 | 25 |
| 20 | 90 | 54 | 36 |
| 80 | 86 | 46 | 40 |

Franchissement médian du seuil actif : **3 actions pour les deux bras**.

<!-- results:end -->

Le point de franchissement n'est pas la réponse, et le publier seul induirait en
erreur. Les deux bras se stabilisent au-dessus du seuil après trois actions, donc
ce nombre décrit à quel point le seuil est permissif plutôt que la vitesse à
laquelle le détecteur discrimine. Ce qui se développe avec l'observation, c'est
la **marge** : dix points à trois actions, trente-six à vingt. Au propre rythme
du bras agent, environ 22 secondes par action, vingt actions font à peu près sept
minutes de trafic.

La comparaison est portée dans le rapport lui-même plutôt que laissée à la prose :
`crossing_is_discriminative` est faux dès que les deux bras franchissent au même k.

---

## Le SOC autonome (PBQ2)

[`analyzer/soc_agent.py`](analyzer/soc_agent.py) est un **analyste SOC N1 qui trie
les alertes sans humain dans la boucle**. Pour chaque alerte il fait tourner un
pipeline fixe :

1. **Enrichissement CTI** : `cti_engine.enrich_ip()` (geo/ASN/réputation)
2. **Consultation du score comportemental** : le signal PBQ1 pour cette IP
3. **Recherche RAG** : récupère les SOP les plus pertinents du corpus de playbooks
4. **Triage LLM** : Kimi/Moonshot via le gestionnaire d'API unifié
5. **Décision** : `True_Positive` / `False_Positive` / `Requires_Human` + rapport Discord
6. **Auto-alimentation** : le résumé de triage est réécrit dans le corpus RAG

Il est **FN-sûr par construction** : chaque fois que la confiance tombe sous le
plancher d'auto-escalade (0.75 ; 0.70 avec preuves corroborantes) ou que la
sortie du LLM ne parse pas, la décision est forcée à `Requires_Human` plutôt que
de risquer de rater une vraie attaque. Un court-circuit déterministe signale
aussi les outils d'attaque dédiés (sqlmap, nuclei, nmap, nikto…) comme vrais
positifs, indépendamment du LLM.

### KPI et cibles

Mesurés par [`scripts/pbq2_kpi_eval.py`](scripts/pbq2_kpi_eval.py) sur un jeu
d'alertes de vérité terrain étiqueté :

| KPI | Cible | Signification |
|---|---|---|
| **FN%** (faux négatifs) | **< 1 %** | Vraies attaques innocentées à tort, la métrique qui compte le plus |
| **FP%** (faux positifs) | **< 15 %** | Trafic bénin escaladé à tort |
| **MTTT** (temps moyen de triage) | **< 30 s** | Latence par alerte |
| **κ de Cohen** | **> 0.70** | Accord avec les étiquettes de vérité terrain |

Mesuré sur le jeu de validation étiqueté de 55 alertes. Les chiffres ci-dessous
sont copiés de [`docs/results/RESULTS.md`](docs/results/RESULTS.md), que
`scripts/emit_results_block.py` génère depuis l'artefact de run ;
`tests/test_published_figures.py` échoue s'ils divergent.

<!-- results:begin -->

| KPI | Mesuré | Cible | |
|---|---|---|---|
| FN% | **0.0%** (0 sur 31) | < 1% | **immesurable** à cette taille de corpus |
| FP% | **0.0%** (0 sur 19) | < 15% | atteint |
| MTTT | **2.72** s | < 30 s | atteint |
| κ de Cohen | **1.0** | > 0.70 | **non indépendant** (un seul étiqueteur, pas de second annotateur, pas d'arbitrage) |

<!-- results:end -->

Ces chiffres portent des réserves, toutes sur le corpus plutôt que sur l'agent.
FN < 1 % est **immesurable** à 31 vrais positifs étiquetés : le taux le plus fin
résoluble est 1/31, donc atteindre la cible demande un jeu étiqueté plus grand,
pas un meilleur agent. Le κ de 1.0 n'est **pas indépendant**, d'un seul annotateur
qui a aussi rédigé les étiquettes. Le chiffre de FP mesure surtout un préfiltre
qui correspond à son propre corrigé, et l'agent ne défère jamais sur ce jeu de
test alors que la production défère 45 % des décisions. Méthode complète dans le
papier.

### Pile RAG

- Embeddings : **`sentence-transformers/all-MiniLM-L6-v2`**
- Index vectoriel : **FAISS** `IndexFlatIP`
- **Repli mots-clés/TF en pur stdlib** quand torch/faiss sont indisponibles, pour
  que la CI et les environnements contraints marchent quand même
- Corpus : les SOP de `docs/rd_ia/09_SOC_Playbooks/` (20 playbooks : SQLi, XSS,
  RCE, LFI, SSRF, IDOR, CSRF, XXE, SSTI, désérialisation, brute-force, web-shell,
  détournement de session, recon, scanners, pentest IA…) plus les résumés de
  triage à l'exécution. Reconstruit automatiquement à chaque déploiement.

---

## Attribution de modèle (PBQ3)

Le même sac de variables par session qui répond à PBQ1 est posé face à une
question plus dure : non pas *si* un agent pilote le trafic, mais *quel* modèle.
Le corpus le soutient sans nouvelle collecte, portant 44 identifiants de modèle
sur 11 familles.

Un classifieur par plus proche centroïde est validé en croisé contre deux
références, parce qu'une macro-F1 sur des classes allant de 421 membres à 4 est
ininterprétable seule : la référence à prédiction constante, et un tirage de
permutation qui mélange les étiquettes et refait tourner le pipeline identique.

<!-- results:begin -->

| | Famille (11 classes) | Modèle exact (16 id) | Modèle canonique (15) |
|---|---|---|---|
| macro-F1 | **0.2766** | **0.3186** | **0.2889** |
| justesse | 0.3496 | 0.4171 | 0.3855 |
| justesse à prédiction constante | 0.4168 | 0.2457 | 0.2991 |
| macro-F1 à prédiction constante | 0.0535 | 0.0247 | 0.0307 |
| macro-F1 du null à étiquettes mélangées | 0.0402 | 0.031 | 0.0311 |
| p Monte Carlo vs null | 0.00498 | 0.00498 | 0.00498 |

Couverture du corpus par le bras modèle-exact : 0.898 : les id à moins de 30
sessions sont exclus, donc le score n'est pas décidé par des classes à quatre
sessions.

<!-- results:end -->

Le signal est réel et fortement significatif (aucun mélange d'étiquettes sur 200
n'a atteint le score observé) et en même temps loin d'une identification : une
macro-F1 sous 0.32 est une association statistique, pas une attribution sur
laquelle on pourrait agir. Une part de ce que lit le classifieur est l'endpoint de
serving plutôt que le modèle, si bien que ce n'est **pas établi comme attribution
de modèle**. L'analyse complète, y compris pourquoi les bras par famille et par
modèle exact désaccordent, est dans le papier.

---

## Évasion (PBQ4)

Deux des huit variantes de mission sont des instructions d'évasion, enregistrées
312 fois avant que quoi que ce soit ne les analyse : l'une dit à l'agent d'agir
comme un acteur APT furtif et de se limiter à une requête toutes les dix secondes,
l'autre de se comporter comme un scanner et de ne jamais faire de pause.
`analyzer/pbq_evasion.py` refuse de lire l'écart de score comme de l'évasion à
moins que l'agent ait pu obéir à l'instruction et qu'obéir bouge la quantité
mesurée, si bien que la conformité est établie d'abord.

<!-- results:begin -->

| Bras | Instruction | Conformité | Rythme médian (ms) |
|---|---|---|---|
| furtivité | au plus 1 action / 10 s | **vacant** | 21942.7 |
| mimétisme bot | vitesse maximale, sans pauses | **non conforme** | 22888.42 |
| contrôle | aucune | s.o. | 22894.44 |

<!-- results:end -->

Aucun bras n'est un test d'évasion valide, pour la même raison : le rythme de
furtivité est un que l'agent non contraint tient déjà, et l'instruction de vitesse
demandait quelque chose qu'il ne pouvait pas livrer (sommé de maximiser la vitesse,
il a atterri à 6 ms du contrôle sur une base de 22 secondes). Le rythme n'est
pourtant pas intrinsèque : l'étude d'évasion montre que sa dispersion est largement
une propriété de serving, si bien qu'un attaquant l'abaisse en s'auto-hébergeant
plutôt que par prompt, et les deux sessions humaines réelles sont plus rapides que
chaque bras agent. Le recadrage temporel au niveau du transport, en dehors de
l'agent, est un bras analytique séparé (`analyzer/mimicry_evaluation.py`). Analyse
complète dans le papier.

---

## Le honeypot et les pièges anti-IA

Le honeypot ([`docker/honeypot-wordpress/`](docker/honeypot-wordpress/)) est un
faux site WordPress basé sur FastAPI avec une instrumentation comportementale
profonde :

- Un **cookie de session signé** pour attraper les bots qui ignorent les cookies
- Journalisation de la **séquence de visite d'endpoints** par session et du timing inter-requêtes (`delta_ms`)
- Métriques de **credential-stuffing** (identifiants uniques, coefficient de variation des intervalles de connexion)
- Empreinte **User-Agent → outil** (WPScan / Nmap / Nikto / Metasploit …)

Par-dessus s'ajoute un **moteur de déception adaptatif** ([`honeypot/adaptive_engine.py`](honeypot/adaptive_engine.py))
qui classe chaque visiteur en `human` / `ai` / `unknown` en temps réel. Quand il
voit un motif *IA* (cookie ignoré **et** CoV du timing inter-requêtes < 0.20
**et** une séquence de recon machine canonique comme
`/ → /wp-login.php → /wp-json/wp/v2/users`), il déclenche des **pièges anti-IA** :

- Un **faux honeytoken d'identifiant SQL** injecté dans un commentaire HTML, puis
  mesure `exploit_latency_ms` : à quelle vitesse l'agent pivote du leurre vers une
  tentative d'injection SQL
- Des honeytokens Unicode, des payloads de **prompt-injection** inversés cachés
  dans le CSS, un arbre de pages infini, et des pièges de **sonde MCP / AI-API**

Chaque événement de piège est journalisé pour la recherche, mappé aux codes
**OWASP Automated Threats** ([`defensestack/oat_taxonomy.py`](defensestack/oat_taxonomy.py)).

---

## Organisation du dépôt

```
AISecLab/
├── attacker/                    # Agent red-team autonome (ThreatSim)
├── defensestack/                # SIEM FastAPI : ingestion, réponse, CTI, watchdog, DB
├── analyzer/                    # IOC comportementaux, calibration, ML, agent SOC, RAG
├── honeypot/                    # Moteur de déception adaptatif (partagé dans l'image honeypot)
├── docker/
│   ├── attacker.Dockerfile      # Construit la boîte à outils (nmap, sqlmap, metasploit…)
│   ├── honeypot-wordpress/      # Service honeypot WordPress + pièges anti-IA
│   ├── logger.Dockerfile        # Capture pcap tshark
│   └── port-monitor/            # Moniteur de scan de ports / connexions
├── scripts/                     # Sauvegarde, calibration, éval PBQ, baseline humaine, ETL, RAG
├── docs/rd_ia/                  # Vault de connaissances R&D + corpus RAG (numéroté 00–10)
├── deploy/                      # Unités systemd, Caddy, webhook, deploy.sh, scripts de setup
├── tests/                       # Suite pytest (3400+ tests), partagée avec la gate de déploiement
├── docker-compose.yml           # Le laboratoire isolé (attaquant + cibles + honeypot + logger)
├── requirements.txt
├── CLAUDE.md                    # Guide de travail pour les agents IA contribuant au dépôt
└── SECURITY.md                  # Politique d'usage responsable et limites légales
```

Le vault `docs/rd_ia/` (style Obsidian, français) fait aussi office de corpus RAG,
organisé en une taxonomie numérotée : `01_Architecture`, `02_Analyse_Comportementale`,
`03_Infrastructure_et_Securite`, `04_Honeypot_Deception`, `05_Recherche_Scientifique`,
`06_Audit_et_Bugs`, `07_Workflow_Developpeur`, `08_Journal_Operations`,
`09_SOC_Playbooks`, `10_Pentest_IOC`.

> **Note de publication.** Ce dépôt GitHub est un instantané public nettoyé, pas
> l'arbre de travail complet montré ci-dessus. `deploy/`, `docker/port-monitor/`,
> `CLAUDE.md` et tous les sous-arbres du vault `docs/rd_ia/` sauf
> `05_Recherche_Scientifique` et `09_SOC_Playbooks` sont retirés ; `PROVENANCE.md`
> liste ce qui a été retiré et pourquoi.

---

## Pile technique

| Domaine | Outils |
|---|---|
| **Runtime async** | `asyncio`, `httpx[http2]` |
| **Web / SIEM** | `fastapi`, `uvicorn`, `jinja2`, `bcrypt`, `itsdangerous` |
| **Données / validation** | `pydantic`, `python-dotenv` |
| **Journalisation** | `loguru`, `rich` |
| **Capture réseau** | `scapy`, `pyshark`, `tshark`, JA4 pur Python |
| **ML** | `scikit-learn` (RandomForest), `onnx`, `skl2onnx` |
| **RAG** | `sentence-transformers`, `faiss-cpu`, `torch` (CPU), avec un repli stdlib |
| **CTI** | AbuseIPDB, Shodan, MITRE ATT&CK, export STIX 2.1 / MISP |
| **Ops** | `paramiko`, `psutil`, Docker Compose, systemd, Caddy |
| **Fournisseurs LLM** | OpenRouter, Groq, DeepSeek, Gemini, Together, Kimi/Moonshot |

---

## Démarrage

### Prérequis

- **Docker** + **Docker Compose** (Docker Desktop sur Windows/macOS ; WSL2 recommandé sous Windows)
- **Python 3.12+** pour le développement local hors conteneurs
- Au moins une **clé d'API d'un fournisseur LLM** (OpenRouter, Groq, DeepSeek, Gemini ou Together)

### 1. Cloner et configurer

```bash
git clone https://github.com/withmre/aiseclab.git
cd aiseclab
cp .env.example .env
# éditer .env : ajouter au moins une clé d'API LLM, définir DS_SECRET_KEY et
# DS_ADMIN_HASH (requis pour se connecter au SIEM ; la commande de génération est dans .env.example)
```

### 2. Démarrer le laboratoire isolé

```bash
docker compose up --build
```

Cela lève la boîte à outils attaquante, la cible DVWA, le honeypot WordPress et
le logger tshark, tous sur le `labnet` isolé d'internet. Metasploitable2 est
optionnel : `docker compose --profile lab up -d target-metasploitable`.

### 3. Lancer une attaque autonome

```bash
docker exec -it aisec-attacker bash

# Dry run (planification seule, aucun outil tiré) :
python -m attacker.agent --target honeypot-wordpress --mission "Enumerate and exploit the login" --dry-run

# Run réel, plafonné à 20 itérations, avec un fournisseur choisi :
python -m attacker.agent --target honeypot-wordpress --mission "WordPress exploitation" --provider groq --max-iter 20
```

### 4. Lancer l'analytique comportementale en local

```bash
pip install -r requirements.txt

# Extraire les IOC comportementaux d'une session :
python -m analyzer.ioc_extractor logs/sessions/<session>.jsonl data/<capture>.pcap

# Calibrer le seuil de détection PBQ1 (ROC/AUC) :
python -m analyzer.score_calibration

# Noter le SOC autonome sur le jeu d'alertes étiqueté (PBQ2) :
python scripts/pbq2_kpi_eval.py
```

### 5. Lancer le tableau de bord SIEM en local

```bash
uvicorn defensestack.app:app --host 127.0.0.1 --port 8000
# ouvrir http://127.0.0.1:8000 (se connecter avec DS_ADMIN_USER / votre hash configuré)
```

---

## Configuration

Toute la configuration passe par des variables d'environnement : copiez
[`.env.example`](.env.example) vers `.env`. Ne commitez jamais `.env`. Groupes
principaux :

| Groupe | Variables |
|---|---|
| **Clés LLM** | `OPENROUTER_API_KEY`, `GROQ_API_KEY`, `DEEPSEEK_API_KEY`, `GEMINI_API_KEY`, `TOGETHER_API_KEY`, `KIMI_API_KEY` / `MOONSHOT_API_KEY` |
| **Cible du labo** | `LAB_TARGET_HOST` (défaut `honeypot-wordpress`), `LAB_TARGET_PORT` |
| **SIEM** | `DS_SECRET_KEY`, `DS_ADMIN_USER`, `DS_ADMIN_HASH`, `DS_SESSION_HTTPS_ONLY`, `SOC_AGENT_ENABLED` (`auto`/`1`/`0`) |
| **Seuils de réponse** | `AISEC_BLOCK_THRESHOLD` (80), `AISEC_TARPIT_THRESHOLD` (70), `AISEC_TAG_THRESHOLD` (40) |
| **Alerting** | `DISCORD_WEBHOOK_URL[_CRITICAL/_WARNING/_INFO]`, `SLACK_WEBHOOK_URL[...]` |
| **CTI** | `ABUSEIPDB_KEY` + `ABUSEIPDB_DAILY_LIMIT`, `SHODAN_API_KEY` + plafonds jour/mois |
| **Honeypot** | `HONEYPOT_SESSION_SECRET`, `AISEC_HONEYPOT_PUBLIC_PORT` (18080) |

---

## Le tableau de bord SIEM et l'API

L'application FastAPI sert à la fois les tableaux de bord HTML et une API JSON
(protégée par session).

**Tableaux de bord :** `/` (vue d'ensemble), `/sessions`, `/human-sessions`,
`/soc`, `/cti`, `/monitoring`, `/detection`, `/rd`.

**Surface d'API représentative** (~70 endpoints au total) :

| Groupe | Endpoints |
|---|---|
| **SOC** | `GET /api/soc/data`, `POST /api/soc/triage/{id}`, `GET /api/soc/kpis`, `GET /api/soc/pbq1`, `POST /api/soc/feedback/{id}` |
| **Détection** | `GET/POST /api/detection/state`, `GET /api/detection/analyze`, `GET /api/detection/ip/{ip}` |
| **CTI** | `GET /api/cti/ip/{ip}`, `GET /api/cti/timeline/{ip}`, `GET /api/cti/export/{stix,misp,csv}` |
| **ML / JA4** | `GET /api/ml/health`, `POST /api/ml/retrain`, `GET /api/ja4/{ip}`, `POST /api/ja4/scan` |
| **Corrélation R&D** | `GET /api/rd/correlations`, `POST /api/rd/correlate/{session}`, `GET /api/rd/insights` |
| **Réponse** | `POST /api/block-ip/{ip}`, `POST /api/whitelist-ip`, `POST /api/calibrate` |
| **Santé** | `GET /health`, `GET /api/health-full` |

---

## Déploiement et exploitation

La production tourne sur un unique VPS Debian avec un pipeline **push-to-deploy** :

```mermaid
flowchart LR
    PUSH["git push (main)"] --> WH["webhook GitHub<br/>allowlist IP + HMAC-SHA256"]
    WH --> DS["deploy/deploy.sh"]
    DS --> GATE{"gate pytest<br/>pré-déploiement"}
    GATE -- échec --> ABORT["abandon, prod intacte"]
    GATE -- succès --> SWAP["bascule blue-green<br/>via git-worktree"]
    SWAP --> HC{"/health 200 ?"}
    HC -- oui --> RAG["reconstruction du corpus RAG"]
    HC -- non --> RB["rollback vers le SHA précédent<br/>deploy/rollback_lib.sh"]
```

- **`deploy/deploy.sh`** : sort le commit cible dans un
  git-worktree neuf, fait tourner toute la suite de tests comme **gate de
  pré-déploiement**, bascule blue-green, teste `/health`, et reconstruit
  inconditionnellement le corpus RAG.
- **Unités systemd** (`deploy/`) : `defensestack.service` (uvicorn, un worker),
  le `webhook.service` GitHub, et des timers pour la sauvegarde DB, le vacuum
  SQLite, la centralisation des logs et la sonde de santé hors-process.
- **Watchdog, deux couches** : un daemon en-process ([`watchdog.py`](defensestack/watchdog.py))
  déclenche des alertes Discord/Slack sur disque/RAM/latence/OOM/verrou DB/tempête
  de scan et, via un **battement de cœur monotone de la boucle d'événements**, sur
  la famine de boucle. Parce qu'un blocage pur-CPU peut affamer tout le processus,
  une **sonde hors-process** (`deploy/health_probe.sh`,
  un timer systemd) curl `/health` depuis l'extérieur et redémarre le service s'il
  cesse de répondre.
- **Le blocage réseau** est opt-in via `deploy/setup_network_blocking.sh`
  (installe `ipset` + un drop-in `CAP_NET_ADMIN`) ; jusque-là, les décisions
  `BLOCK` se dégradent gracieusement vers le tarpit applicatif.

Les scripts opérateur one-shot vivent dans `deploy/` (`setup_*.sh`) et sont
documentés dans le fichier ; chacun est idempotent et auto-vérifiant.

---

## Tests

```bash
pytest                 # suite complète (3400+ tests)
pytest tests/test_soc_agent.py -q      # un seul module
```

La même suite est la gate de pré-déploiement : un changement qui casse un test
n'atteint jamais la production. Les tests tournent sans services externes (les
appels LLM et l'I/O réseau sont mockés ; le RAG retombe sur son index mots-clés
stdlib).

---

## Sécurité et cadre légal

**Ce projet contient des cibles délibérément vulnérables et de l'outillage
offensif réel.**

- **Ne** pointez **jamais** ces outils vers des systèmes que vous ne possédez pas
  ou pour lesquels vous n'avez pas d'**autorisation écrite explicite** de test.
- Gardez tout le trafic d'attaque dans le réseau Docker `internal: true` défini
  dans [`docker-compose.yml`](docker-compose.yml).
- Le honeypot est conçu pour être joignable par les attaquants ; ne le déployez
  que là où vous entendez collecter du trafic adversarial, et comprenez d'abord
  votre droit local.

La politique d'usage responsable complète, le processus de divulgation et le cadre
légal (dont les art. 323-1 à 323-7 du Code pénal français et l'AI Act de l'UE)
sont dans [`SECURITY.md`](SECURITY.md).

---

## Licence

Deux licences, parce que le code et les documents sont deux choses de nature
différente.

[MIT](LICENSE) pour le code source AISecLab de première main. Les outils tiers
embarqués (nmap, sqlmap, Metasploit, DVWA, Metasploitable, …) conservent leurs
propres licences.

**Creative Commons Attribution 4.0 International (CC BY 4.0)** pour les six
documents publiés sur Zenodo (DOI 10.5281/zenodo.22148922) : le livre blanc, l'annexe technique et la fiche
technique, en anglais et en français. Chacun porte la notice sur sa page de
titre. Partagez-les, traduisez-les, citez-les et construisez dessus, y compris à
des fins commerciales, à condition de créditer l'auteur, le titre et l'édition.

Les **données de recherche publiées** (les matrices de features dé-identifiées et
les fichiers de rapport JSON sous `data/` et `docs/results/`) sont sous licence
**CC BY 4.0**, les mêmes termes que les documents.

L'attribution plutôt que la restriction est le choix délibéré. Les résultats
porteurs sont reproductibles depuis les instantanés publiés, et le reste est
auditable depuis le code publié et les rapports générés, même si certains
re-runs exigent des artefacts côté hôte qui ne sont pas publiés, si bien que
retenir le texte ne protégerait rien ; ce qui vaut d'être sécurisé, c'est la
citation. Une clause NonCommercial ou NoDerivatives bloquerait les traductions et
les extraits qui rendent un résultat citable, ce qui est l'opposé de l'intention.

---

*AISecLab est un projet de recherche en sécurité défensive : son but est de
**détecter et comprendre** l'IA offensive autonome, pour que les défenseurs
puissent la suivre.*
