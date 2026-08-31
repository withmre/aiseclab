---
type: recherche
date: 2026-08-17
status: actif
id: RECH_PLAN_002
tags:
- pbq1
- papier
- phase2
- reviewer
- provenance
- agency
- adversarial
- design
parent: INDEX_RECHERCHE_001
---

# Plan de phase 2 : du white paper au papier de recherche (revue externe 2026-08-17)

Backlog ordonné de la phase 2. Citer les items `RECH-PLAN-002#N`. Ne pas
re-dériver, amender ce fichier. Compagnon de `RECH-PLAN-001`
([[Plan_Action_PBQ1_Post_Recherche_2026-08-02]]), qui reste la source des items
d'expérience PBQ1 ; celui-ci ordonne la phase finale du papier.

## Contexte

Un relecteur externe a lu le livre (95 pages, 2e édition) comme un reviewer de
conférence et l'a inspecté page par page. Verdict : **le fond est nettement
meilleur que la forme**. La recherche a un vrai contrôle expérimental et des
réflexes méthodologiques rares ; mais certaines conclusions dépassent le design,
et l'esthétique accumule les marqueurs d'« AI-generated research report ».
Point clé du relecteur, et il a raison : **le document contient déjà l'essentiel
de sa propre critique** (leakage, shortcuts, provenance, contrôles négatifs,
données insuffisantes). La phase 2 exploite ça au lieu de le masquer.

La consigne opérateur : phase 2 agressive, terminer proprement et vite. Un seul
résultat difficile à réfuter vaut mieux qu'un white paper qui prouve beaucoup.

## 1. Confirmation indépendante des chiffres (fait le 2026-08-17)

Tous vérifiés contre `docs/results/RESULTS.md` et `data/calibration_report.json`,
zéro écart :

- Agent vs commodity : AUC 1.0, bande vide [15,33].
- Agent vs scripted twin (canal apparié) : AUC **0.522**, IC [0.448, 0.592].
- Classifieur timing (burstiness, CoV, Hurst) : AUC **0.8608** [0.787, 0.925],
  **n = 1229 AI / 12 scripted**. Structure seule 0.9825, six features 0.9993.
- Attribution familles : accuracy **0.3496 perd** contre le baseline constant
  0.4168 ; macro-F1 0.2766 vs baseline 0.0535. Canonique (confond fournisseur
  replié) macro-F1 0.2889.
- PBQ2 : 55 alertes (31 TP, 19 FP, 5 ambigües). Chemin LLM = **19 décisions
  seulement** (17 TP, 2 TN) dont **2 négatifs**. Le reste (31) résolu par
  short-circuit avant le LLM.
- Biblio 9 entrées, 95 pages.

Le relecteur n'a inventé aucun chiffre. Ses critiques portent sur
l'**interprétation** et la **présentation**, pas sur les mesures.

## 2. Le vrai papier

Titre visé :

> **The Detector Was Right for the Wrong Reason**
> *Separating provenance, automation, and agency in behavioural detection of
> LLM-driven offensive agents.*

La contribution originale n'est pas « les LLM ont une signature ». C'est :

> **Un détecteur qui paraît parfait sur un benchmark naïf peut mesurer
> parfaitement la mauvaise variable latente.**

Centre narratif = la séquence, qui doit devenir **la** figure du papier :

```
Commodity benchmark        AUC 1.00
        v  (matched scripted control)
Matched scripted twin      AUC 0.52
        v  (timing-variance classifier, offline)
Timing variance            AUC 0.86
        v  (adversarial mimic)
                              ?
```

Le `?` final est le trou expérimental que la phase 2 doit combler (section 4).

## 3. Claims à dégrader (honnêteté) — priorité haute, peu coûteux

Chaque item : formulation actuelle -> cible, et le fichier qui porte le texte.

1. **Timing = latence d'inférence (causalité non mesurée).** Ne PAS titrer
   « LLMs are detectable through inference-time variance ». Cible :
   « Timing variability carries information that distinguishes the LLM-driven
   planner from a deterministic execution policy *in our setting* », suivi de
   « the mechanism responsible remains unresolved » (réseau, provider queueing,
   tool exec, retries, honeypot, harness scheduling sont tous des candidats).
   Le papier reconnaît déjà que le signal peut être propre au harness ; il faut
   que le TITRE et l'abstract le reflètent. Fichiers : `chapters/05_agency`,
   `00_executive_summary`, générateur macro de la légende.

2. **Attribution de modèle -> clustering de serving-configs.** Renommer la
   section PBQ3 « which model is driving the agent? » en
   « Behavioural clustering of serving configurations », et écrire
   « model identity remains partially confounded with provider and endpoint ».
   RESULTS.md le dit déjà en prose (« provider and its serving latency, not the
   model ») ; c'est le titre et le cadrage qui sur-vendent. Fichier :
   `chapters/06_other_questions` (bloc PBQ3), `PBQ3_PBQ4_Definition.md`.

3. **Reproductibilité.** Distinguer « computationally reproducible /
   analysis-reproducible from released artifacts » de « reproducible
   experiment ». Le build est reproductible ; l'expérience complète ne l'est pas
   depuis un clone (données non publiées). Le papier le dit une fois ; homogénéiser
   le vocabulaire partout. Fichiers : `appendices/C_reproduction`, `REPRODUCING.md`.

4. **« No verified matched-channel comparison exists ».** Trop fort pour une
   revue non systématique. Cible : « Our literature search (bases X, queries Y,
   date Z, inclusion criteria) did not identify a study satisfying... ». Ajouter
   bases consultées, requêtes, dates, critères d'inclusion/exclusion, nombre de
   papiers analysés. Fichier : `chapters/02_positioning` + les 3 revues de litté
   sources.

5. **Sélection non aléatoire des 12/72.** Le classifieur timing tourne sur les
   12 sessions scripted assez longues pour estimer les 3 estimateurs, pas un
   tirage aléatoire de 12. Le dire explicitement comme un **biais de sélection**,
   pas une note de bas de page : la population négative est « scripted sessions
   long enough to yield the three timing estimators », ce qui n'est pas
   « scripted automation » en général. Fichier : `chapters/05_agency`.

6. **PBQ2 dégradé en validation d'ingénierie.** 55 alertes, 1 annotateur, source
   quasi confondue avec le label, 2 négatifs seulement passent par le LLM. Ce
   n'est pas encore un résultat de recherche. Réduire de moitié, déplacer sous
   « Engineering validation », retirer de la hiérarchie principale. Fichiers :
   `chapters/06_other_questions`, hiérarchie du sommaire.

7. **AUC = 1.0 rhétoriquement dangereux.** Inverser la hiérarchie visuelle :
   ne jamais afficher `AUC 1.00` seul en gros. Toujours dans la chute
   1.00 -> 0.52 -> 0.86. La perfection vient du problème de benchmark, le montrer.

## 4. Expériences à ajouter (la vraie science) — le coeur de la phase 2

Sans au moins la première, le 0.86 reste « LLM vs script déterministe », pas
« agency vs automation ».

### 4.1 Hard scripted control ladder (S0 -> S4) — PRIORITÉ 1

Le scripted twin actuel est déterministe, donc trop facile : les features
structurelles le trouvent par construction. Construire une échelle :

- **S0** deterministic script (le contrôle actuel).
- **S1** randomized script : même campagne, randomiser timing, ordre des outils,
  pauses, ordre des payloads, retries, choix entre chemins équivalents.
- **S2** adaptive script : policy déterministe mais conditionnelle au résultat
  (`if response==X: A else: B`).
- **S3** stochastic policy : agent non-LLM à policy probabiliste.
- **S4** LLM planner (l'agent).

Mesurer l'AUC du timing (et du composite) à chaque échelon. Si le 0.86 tient
contre S1-S3 non-LLM, c'est de l'agency ; s'il s'effondre dès S1, c'était
« LLM vs script rigide ». Étend `RECH-PLAN-001` Part G (adversarial mimicry).
Code : `attacker/scripted_attacker.py` (ajouter les variantes S1-S3),
`analyzer/pbq1_h2_scripted.py`, nouveau rapport `data/pbq1_h2_ladder_report.json`.

### 4.2 Généralisation : leave-one-harness-out / leave-one-model-out — PRIORITÉ 2

Réfute la pseudo-réplication. 1229 sessions du même harness/mission/modèle ne
sont pas 1229 expériences indépendantes. Deux volets :

- **Splits par facteur** : campagne, mission, modèle, provider, période, target,
  harness. Cross-validation groupée (jamais un split i.i.d. naïf).
- **Leave-one-harness-out / leave-one-model-out** : au moins 2-3 implémentations
  d'agent indépendantes (un 2e harness). Dit si le phénomène est l'agent ou
  notre code.
- **Décomposition de variance** (ANOVA) : quelle part de la variance
  comportementale va à Agency / Model / Harness / Provider / Target / Mission /
  Network. Bien plus fort que l'AUC seul. Code : `analyzer/variance_decomposition.py`
  existe déjà (lire `eta_sq_adjusted`), à étendre au facteur harness.

### 4.3 Evasion à budget (le résultat sécurité) — PRIORITÉ 3

PBQ4 est « untested » aujourd'hui, ce qui est honnête, mais c'est presque le
coeur de la question sécurité. Un adversaire qui connaît timing/entropy/coverage
peut les manipuler. Construire un adversaire à budget :

- Attack A : temporal smoothing (délai contrôlé).
- Attack B : structural smoothing (policy plus fixe, moins de diversité).
- Attack C : feature-aware evasion (optimise explicitement le score).
- Attack D : cost-constrained (minimise `detector_score + latency + failed_actions`).

Résultat visé, bien plus fort qu'une AUC : « une détection à 0.86 existe, mais la
contourner coûte X s, Y requêtes, Z% de succès en moins ». Code :
`analyzer/pbq_evasion.py`, `scripts/pbq4_evasion_eval.py`, harness d'évasion forcée
déjà présent (voir PBQ4 forced-strategy arm).

## 5. Structure et design du papier

### 5.1 Deux objets au lieu d'un

- **Papier principal ~14-22 pages** : Abstract, Intro, Research questions,
  Experimental design, Matched-control experiment, Main results, Timing signal,
  Threat model / evasion, Limitations, Discussion, Conclusion.
- **Technical appendix 40-70 pages** : rubrique de scoring, datasheet,
  reproduction, source lineage, redaction, machinerie build/style, résultats
  secondaires, tables complètes.

Le document actuel mélange papier + audit + doc technique + rapport de labo.

### 5.2 Méta-discours à couper du corps (vers l'appendice)

- « How to read this document », « Verdict conventions », « What is claimed /
  not claimed ».
- Les gros blocs encadrés `MEASURED` / `NOT ESTABLISHED` / `HYPOTHESIS`.
- Les explications du pipeline de génération PDF, du style gate, d'une partie de
  la provenance des macros.
- Les phrases « The paper says X, but what it really means is Y » : une fois la
  méthode meilleure, le lecteur arrive à Y seul.
- Les phrases qui racontent la qualité (« the rule exists because the alternative
  failed four times »). Montrer les artefacts, pas raconter la rigueur.

Un reviewer comprend la différence estimation/hypothèse sans deux pages
d'explication. **Le remède à l'AI slop n'est pas plus de minimalisme, c'est
moins de décor et plus de preuves** : une vraie figure de données brutes bat un
callout, une table de résultats complète bat un badge `MEASURED`, un contrôle
adversarial bat un encadré `HYPOTHESIS`.

### 5.3 Design : sortir de l'esthétique « consulting / generated PDF »

Marqueurs à retirer (diagnostic design 7/10 slop du relecteur) :

- Barres verticales bleues/orange répétées, callouts, labels uppercase omniprésents.
- Deux couleurs sémantiques (bleu = info, orange = résultat) : artificiel.
- Grands numéros de chapitre gris pâle (`5`, `6`, `7`) : marqueur « brand guideline ».
- Micro-infographies à la place de figures.

Direction cible = **serious systems/security paper** : noir + blanc + gris + UNE
couleur d'accent (bleu profond OU rouge/brun) réservée au résultat statistique
important ; pas de rectangles décoratifs ; en-têtes de chapitre sobres
(`5  Agency Signal`) ; la couleur n'est jamais le mécanisme de classification
(déjà grayscale-safe, aller plus loin).

Première page sobre (titre, sous-titre provenance/agency, auteur, « Research
Report, August 2026 »), puis immédiatement la figure de chute 1.00/0.52/0.86.

### 5.4 Figures scientifiques, pas infographiques

Figure centrale à 3 panneaux, mêmes axes/conventions :

- **A** ROC/distribution agent vs commodity.
- **B** distribution agent vs scripted.
- **C** timing features agent vs scripted.

Légende unique : « A detector that appears perfect against commodity traffic
loses its discrimination under a matched control; timing features recover part
of the agency signal offline. »

## 6. Ce qu'on garde absolument (validé par le relecteur)

- La distinction **provenance / agency** : meilleure idée conceptuelle.
- Le **scripted twin** : la colonne vertébrale expérimentale.
- La **missingness baseline** (le presence-only classifier à 0.9448 montre
  exactement le leakage que les benchmarks ratent).
- L'**humilité sur les négatifs** (refus d'appeler « échec d'évasion » ce qui
  n'a pas été exécuté ; refus de conclure sur l'humain à n=2).
- La **provenance des chiffres** (macros depuis artefacts, chaîne anti-dérive).

## 7. Ce qui N'EST PLUS un levier — recrutement humain

**Le recrutement humain n'est PAS une priorité de phase 2 et n'améliore aucun
résultat central.** PBQ1 (nouvelle formulation) = agent vs autres sources de
trafic d'attaque, répondu par H1 et H2 sans aucun humain. H3 humain = étude de
cas optionnelle, n=2, jamais la charge de preuve. Le point d'opération de
déploiement a déjà été recalibré contre le trafic commodity (seuil 25 promu), ce
qui retire le dernier blocage humain. Le relecteur confirme : ne pas sur-pondérer
H3. Voir [[project_pbq1_reframe_correction_2026-08-15]]. **Ne plus proposer le
recrutement humain comme levier de précision ou de PBQ1.** La précision n'est pas
limitée par la calibration ni par le nombre d'humains, elle est saturée là où on
a des données (commodity, AUC 1.0) et la vraie question ouverte est l'agency
(section 4), pas l'humain.

## 8. Backlog ordonné phase 2 (REPRENDRE ICI)

Ordre agressif : dégrader d'abord (cheap, retire le risque de reviewer), puis
l'expérience qui porte le papier, puis structure/design.

| # | Item | Type | Coût | Bloque |
|---|---|---|---|---|
| 1 | Claims à dégrader §3 (7 items, texte + titres) | honnêteté | faible | rien |
| 2 | S1 randomized script + mesure ladder §4.1 | expérience | moyen | le titre agency |
| 3 | S2/S3 adaptive+stochastic §4.1 | expérience | moyen | #2 |
| 4 | Leave-one-model-out + variance decomposition harness §4.2 | expérience | moyen | 2e harness |
| 5 | 2e harness (implémentation agent indépendante) §4.2 | infra | élevé | #4 |
| 6 | Evasion à budget A-D §4.3 | expérience | moyen | rien |
| 7 | Split papier principal / appendice §5.1 | structure | moyen | §3 fait |
| 8 | Couper méta-discours vers appendice §5.2 | structure | faible | #7 |
| 9 | Refonte design sobre §5.3 + figure 3-panneaux §5.4 | design | moyen | #7 |
| 10 | Formaliser la recherche de littérature §3.4 + élargir biblio | rédaction | moyen | rien |

Items indépendants exécutables en parallèle : #1, #6, #10. Chemin critique du
papier : #2 -> #3 (décide si le 0.86 est de l'agency) -> #7 -> #8 -> #9.

## Journal d'exécution

- **Cycle 1 (2026-08-17, `RECH-PLAN-002#1` §3) : claims dégradés, FAIT.** Constat
  en exécutant : le corps du papier était déjà bien couvert (timing déjà en
  `\conjecture`, sélection 12/72 déjà énoncée, attribution déjà conclue en
  serving-config, reproductibilité déjà bornée en annexe C « most of the others
  cannot be recomputed from a clone »). Les surclaims restaient sur les
  **surfaces de tête**. Corrigé : (1) résumé exécutif, la phrase timing passait
  « is set by inference latency ... intrinsic » (fait) -> « we read that
  dispersion as ... a mechanism the study infers rather than measures »
  (conjecture, aligné sur le corps) ; (2) résumé exécutif « attribution ... works »
  -> « recovers a real signal, and what the label names needs care » ; (3) titre
  §PBQ3 « Model attribution » -> « Behavioural clustering of serving
  configurations » (forme courte d'en-tête « Attribution (PBQ3) ») ; (4) titre
  §PBQ2 -> « Autonomous triage: an engineering validation » ; (5) §agency, biais
  de sélection nommé (« selection, and it is not random ... the negative arm is
  that sub-population rather than scripted automation in general »). Zéro chiffre
  touché, `test_paper_style` 14/14, build pdflatex zéro débordement, 472 tests
  paper+redaction verts. **Non refait car déjà honnête** : reproductibilité (item
  §3.3), « no verified comparison » (déjà « a reading of that search, not a survey
  result »), hiérarchie AUC 1.0 (le `\keyfig` héros du résumé est déjà 0.8608, pas
  1.0). **Reste ouvert** : la formalisation complète de la recherche de littérature
  (bases/requêtes/dates, item §3.4 / backlog #10) et la démotion structurelle de
  PBQ2 (déplacement/réduction, cycle structure §5). Prochain : `#2` expé S1.
- **Cycle 2a (2026-08-17, `RECH-PLAN-002#2` §4.1) : code S1, POUSSÉ `4d3f9ef`.**
  `RandomizePolicy` + mode S1 dans `attacker/scripted_attacker.py` (ordre/payloads
  mélangés, retries aléatoires, pauses exponentielles) ; runner `--mode s1` avec
  tags `scripted_s1` **isolés** (aucun query S0/calibration/operating_point ne les
  voit). 32 tests scripted verts. Insight : les 3 features timing sont scale-free,
  donc `pause_mean_s` n'affecte que le temps de run.
- **Cycle 2b (#2, S1 ladder) : FAIT, poussé `8bccb55` (fix+scripts) + part2 (résultat).**
  Résultat honnête ([[Ladder_S1_Randomized_2026-08-18]]) : AI-vs-S0 reproduit
  **0.8608** (validation), AI-vs-S1 **érode à 0.7162** [0.595, 0.824] p 0.00995,
  drop 0.145. S1 exclut encore le hasard mais **IC chevauchants + n=12** ->
  **érosion non établie, sous-puissante**. Partie rigidité, résidu survit. Verdict
  NOT ESTABLISHED dans chapitre 5, macros `\FigLadder*`, section RESULTS. **Bug
  persist attrapé** (`actor_type` en dur -> S1 polluait S0, corrigé + relabel +
  test). **Prochain #3 S2/S3** (adaptive/stochastic) demanderait 2 studies de plus ;
  le verdict S1 « érosion sous-puissante » dit que **le vrai levier est un arm S1
  plus large**, pas seulement S2/S3.
- **Cycle 2b-suivi (2026-08-18) : arm S1 élargi -> SURVIT.** Relancé à 144 sessions
  (fix persist a tenu). AI-vs-S1 **0.7828 [0.714, 0.849]** (n 12->24), borne basse
  bien au-dessus du hasard. **Verdict FLIPPE de « non établie » à SURVIT** : le
  timing est **de l'agentivité, pas la rigidité** (script randomisé toujours
  séparé). Bornes gardées (point 0.078 sous S0, IC chevauchants). Chapitre 5 =
  encadré MEASURED, **résultat élevé au résumé exécutif** (headline). Réponse
  directe à la question n°1 du reviewer.
- **Nuance avant #3** : le ladder teste le classifieur **timing** (déjà répondu par
  S0->S1). S2/S3 changent la **structure**, pas le timing -> ils ne servent qu'en
  étendant `compare()` au set `structural` + logique adaptative dans
  `scripted_attacker`. Sous-étude distincte, pas un re-run.
- **Ledger commits phase 2** : `cbde53a` plan, `38a7642` #1 claims, `4d3f9ef` #2
  code S1, `8bccb55` fix persist+relabel+ladder, `47cd25f` #2 résultat S1 (n12),
  `a506dc7` #2 arm élargi SURVIT (n24), `510657e` headline, `65f20a1` docs.
  Tous déployés+vérifiés.
- **Cycle 2d (#3, canal structurel du ladder) : FAIT, poussé ce cycle.** Mesure
  **sans nouvelle étude VPS** : `compare()` évalue déjà tous les sets et l'arm S1
  (144 sessions) porte déjà les 6 features, donc le canal structurel se lit sur le
  snapshot gelé. `pbq1_ladder_report.py` garde maintenant les 2 canaux (`_channels`
  = un seul fit par arm). **Résultat** : structurel AI-vs-S0 **0.9825** [0.976, 0.988],
  AI-vs-S1 **0.9575** [0.948, 0.967], érosion **0.025** (contre 0.078 timing). **Lecture
  honnête** (encadrée comme telle, jamais au résumé exécutif) : la quasi-invariance
  structurelle est l'**asymétrie attendue, PAS un 2e résultat d'agentivité** — S1
  mélange ordre/payloads mais les estimateurs structurels sont order-independent, donc
  S1 est un **fort contrôle du timing, faible contrôle de la structure**. C'est ce qui
  **fonde S2 empiriquement** : tester la structure comme agentivité exige un script qui
  **génère** de la structure, pas qui mélange un set fixe. Anti-dérive : `\FigLadderStruct*`
  (6 macros), section RESULTS, chapitre 5 paragraphe de contrôle, tests. Rien de publié
  ne bouge (0.8608 reproduit, verdict S1 SURVIT intact). Journal
  [[Ladder_Structural_Channel_2026-08-18]].
  Reste : **#3 reste = attaquant S2 adaptatif** (le seul morceau manquant, l'analyse est
  prête), #5 2e harness, #6 évasion, #7-9 refonte éditoriale, #10 littérature. Ancre de
  reprise = mémoire `project_phase2_execution_state`.
- **Cycle 2e (#4 slice, variance route+période) : FAIT, poussé ce cycle.** Slice
  **sans étude** : l'analyseur variance est déjà générique sur `factor_keys`, seul le
  script `pbq1_variance_decomposition.py` dérive 2 facteurs (0 donnée neuve) :
  **serving_route** (openrouter si slug `vendor/model` sinon native ; même modèle 2
  routes) et **period** (semaine ISO de `start_time`). Régénéré **read-only sur le VPS**
  (corpus VPS-only, script vers `/tmp`, aucune mutation, aucune étude). **Résultat**
  (n=1486) : modèle 0.4503, **serving_route 0.2716** (2 niveaux, mêmes top features que
  le modèle, 27/34 vs 26/34), period 0.1186 (11 sem.), mission 0.0042. Une grande part de
  l'« empreinte modèle » = la route de service seule -> appuie le cadrage serving-config
  (#2) par l'autre bout ; period = terme de dérive. **Non orthogonaux** (route imbriquée
  dans modèle, fournisseurs inégaux/semaine) -> diagnostics de confusion, pas additif.
  Rien de publié ne s'inverse (modèle domine toujours mission >100:1). 10 macros `\FigVar*`,
  RESULTS, chapitre 9, README, `test_variance_factors.py`, journal
  [[Variance_Serving_Route_Period_2026-08-18]]. **Reste inchangé** : #3 S2 adaptatif, #5
  2e harness, #6 évasion, #7-9 refonte, #10 littérature.
- **Cycle 2f-2g (#3 S2 adaptatif) : FAIT, poussé `1f047cd`.** Attaquant non-LLM
  adaptatif (`RandomizePolicy.s2`, `_adaptive_next` branché sur les réponses), étude
  VPS 144 sessions `scripted_s2`, ladder à 3 échelons : structurel AI-vs-S2 **0.9848**
  invariant avec S0 (0.9825)/S1 (0.9575) -> le canal structurel lit un **vocabulaire
  fixe = provenance**, pas le séquencement (rigide/randomisé/adaptatif). Bilan 2 canaux :
  **timing = agentivité** (survit S1), **structure = provenance** (invariant S0/S1/S2).
  Journal [[Ladder_Adaptive_S2_2026-08-18]].
- **Cycle 2h (#10 littérature, §3.4 / claim #4) : FAIT, poussé ce cycle.** Le claim
  « no verified matched-channel comparison exists » était trop fort pour une revue non
  systématique et cachait sa méthode. **Recherche documentée 2026-08-18** (arXiv + web
  scholarly, 4 familles de requêtes, ~40 records, inclusion = source primaire lue sur
  arXiv). **5 primaires vérifiées ajoutées** (biblio 9->14) : PentestGPT (2308.06782),
  HackSynth (2412.01778), LLM Agent Honeypot (2410.13919), FP-Agent (2605.01247), Whose
  Agent Are You? (2606.20910). **Honnête** : les voisins de détection **existent** (le
  cadrage « axe le plus mince / zéro source » était périmé) mais détectent par
  provenance / interaction navigateur / prompt-injection sur l'axe agent-vs-humain, **pas**
  la comparaison appariée planner-vs-script -> l'écart est **précisé, pas fermé**. Claim
  scopé à la recherche. Rien de mesuré ne bouge. `references.bib`, `chapters/02_positioning`,
  `tests/test_positioning_literature.py`, journal [[Literature_Search_Positioning_2026-08-18]].
  Build 98->100 pages, 0 débord, full pytest 3114.
  **Note #6 (évasion) pour éviter de re-dériver** : largement **déjà publiée** (arm
  instruction `vacuous` + arm forced-strategy nul + framing « timing = evasion-robust »).
  Le seul reste = une courbe de coût contre le classifieur 0.86, **délicate** (cible
  d'évasion ambiguë, négatif humain quasi absent, événements bruts VPS-only, tautologique
  à budget plein) -> à ne pas forcer en autonome. **Reste réel** : #5 2e harness, #6
  courbe de coût évasion (délicate), #7-9 refonte éditoriale.
- **Cycle 2i (#4.2 moitié modèle, leave-one-model-out) : FAIT, poussé ce cycle.** La
  décomposition de variance dit modèle >> mission -> objection : le classifieur a-t-il
  appris les modèles du corpus ? `analyzer/leave_one_model_out.py` (réutilise les
  primitives du classifieur publié) : négatif scripted **fixe/partagé**, positif mis de
  côté **un modèle à la fois**, entraîner sur les autres vs scripted, scorer l'exclu.
  Pull read-only du corpus vif (44 modèles, 2106 IA, 72 scripted). **Résultat** : les 2
  canaux **généralisent** — timing 27 modèles, moyenne 0.9289, pire 0.7024 (borne basse
  0.6003) ; structurel moyenne 0.9915, pire 0.8646 (borne basse 0.8099). **Chaque modèle
  exclu dépasse le hasard -> la séparation n'est pas les modèles particuliers.** Bornes :
  AUC in-sample pour le négatif fixe (niveau optimiste, pas comparable au 0.8608 CV) ;
  modèles souvent variantes d'une famille. **Ne ferme PAS la moitié harness (#5).** 8
  macros `\FigLomo*`, bloc RESULTS, chapitre 5, tests, journal
  [[Leave_One_Model_Out_2026-08-18]]. Build 100 pages, 0 débord, full pytest 3119.
- **Cycle 2j (#5 variante modèle local, 2e harness) : FAIT, poussé ce cycle.** L'opérateur
  n'a pas de budget API mais fait tourner un petit modèle local. **2e harness indépendant** :
  `attacker/harness_b.py` = boucle ReAct pilotée par Ollama `dolphin3-abliterated:8b` (zéro API),
  n'importe ni le planner primaire ni les chaînes scriptées ; partage seulement la mesure
  (`ALL_PROBES` + `extract_iocs`). `run_harness_b.py` : agent + script **apparié à la cible**
  (même stub local) -> seul le contrôleur diffère. 24 agent + 30 script, tag isolé `harness_b`.
  **Résultat** : structurel AUC **0.9861** [0.9556, 1.0] p 0.00498 -> `replicates`. **Lecture
  honnête (2 constats)** : (1) la **séparabilité se reproduit** (autre implémentation, petit
  modèle local, toujours distinguée d'un script -> pas l'artefact d'un seul harness ; moteur =
  séquencement, tool_sequence_entropy 0.3464 vs 0.0) ; (2) MAIS la **signature spécifique NON**
  (payload_entropy 1.7551 et coverage 0.375 sous l'agent primaire 4.9342/1.0, et payload sous le
  script 2.2516 -> petit modèle répétitif, point différent, pas un clone). Timing indisponible
  (script pause 0 + latence locale métronomique). Complète le leave-one-model-out. 9 macros
  `\FigHarnessB*`, bloc RESULTS, chapitre 5, tests, journal [[Second_Harness_Local_Model_2026-08-18]].
  Build 100 pages, 0 débord, full pytest 3126. **#5 répondu à échelle réduite (variante modèle
  local) ; un 2e harness plein-échelle reste possible si budget.**

- **Cycle 2k (#5 précision : 2e modèle local, gemma 12B) : FAIT, poussé ce cycle.** L'opérateur
  demandait « reproduis le test dolphin avec gemma 12B pour + de précision ». Objectif : séparer
  l'agentivité d'un modèle *donné* de l'agentivité locale en général, et resserrer la borne en
  poolant. **PIÈGE central du cycle** : gemma-4-abliterated est un modèle de **raisonnement**. Au
  budget terse de dolphin (80 tk) il dépense tout en monologue interne (champ `thinking` séparé
  d'Ollama) -> réponse **vide** -> `_parse` échoue -> **chaque étape était le fallback déterministe,
  pas gemma** (la séquence « figée » qu'on croyait de gemma était en fait le fallback). Fix =
  `think=False` (désactive la passe de raisonnement) : détail de **serving**, pas de logique d'agent.
  Avec ça gemma pilote chaque étape (zéro fallback), varie, atteint `sqlmap` sur la mission SQLi.
  Plombé : `--think {off,on,auto}` + `--num-predict` dans `run_harness_b.py`, `think` dans
  `ollama_llm`. **Config uniforme** (think off, num_predict 512, seed 1234) : dolphin **re-run** au
  même réglage (apples-to-apples), gemma neuf. Rapport multi-modèles :
  `build_pseudo_replication_report` (par modèle + **pooled** sur l'union des sessions agent contre
  le script partagé). **Résultat** : Dolphin (8B) **1.0** [1.0,1.0], Gemma (12B) **0.8597**
  [0.7472,0.9542] p 0.00498, **Pooled (48/30) 0.9319** [0.8715,0.9792], `all_replicate: True`.
  **Lecture (3 constats)** : (1) séparabilité **reproduite sur 2 tailles** -> #5 répondu 2 fois, ni
  artefact d'un harness ni d'une taille ; (2) le **plus gros sépare MOINS bien** (raison honnête) :
  gemma est l'agent le plus **décisif** -> explore recon/exploit mais **fixe** l'énumération, donc
  tool_sequence_entropy **bimodal**, médiane 0.0556 près du script (0.0) tandis que sa moitié variée
  porte la séparation ; le 8B plus bruité oscille -> médiane 0.3317, sépare parfaitement à ce n. Le
  modèle plus brouillon sépare mieux, contre-intuitif ; (3) signature **model-dependent**. Timing
  indisponible les 2. Anti-dérive : `\FigHarnessBGemma*` + `\FigHarnessBPooled*` (macros dolphin
  mises à jour AUC 1.0), table RESULTS 2 modèles, chapitre 5 réécrit, tests `test_harness_b.py`
  (pooling + forme rapport), journal + index maj. **#5 renforcé : séparation robuste à 2 tailles de
  modèle local ; un 2e harness plein-échelle (planner différent, pas juste modèle différent) reste
  le seul cran non couvert si budget.**

- **Cycle 2l (#6 évasion, le résultat sécurité) : FAIT, poussé ce cycle.** L'opérateur a mis 30€
  sur OpenRouter et donné mandat autonome. Convertit la boîte `hypothesis` du chapitre 5 en preuve
  mesurée ; supersede le PBQ4 évasion null. **Grey-box** (l'agent connaît les 2 canaux, pas les
  poids ; white-box banni = tautologique) sur une **échelle de capacité** : qwen7b/gemma12b/qwen14b
  (local VRAM) + Kimi K2.7-code/K3 (OpenRouter, raisonnement natif). Niveaux E0→E3 + knob de délai
  (timeline virtuelle = latence réelle mesurée + délai déclaré, pas de sleep ni de fabrication).
  **Métrique triple** : détectabilité `AUC(agent@E vs script)` + coût d'attaque (outils,
  exploitation) → la frontière détectabilité/efficacité échappe à la tautologie. **PIÈGE** : K2.7/K3
  = modèles de raisonnement (comme gemma) → `content` vide à petit budget → `max_tokens=3000`,
  raisonnement ON (méta-cognition d'évasion), budget guard thread-safe. **RÉSULTAT (3 constats)** :
  (1) **timing = artefact de serving** (CoV E0 local 0.2175 vs API 0.7698) → évadé gratis en
  self-hostant ; (2) **structurel évadé SEULEMENT par un modèle capable et au prix d'une campagne
  plus mince** : K3 baisse son AUC 0.9556→0.7778 (drop 0.178) mais 8.5→5 outils et exploitation
  0.917→0.583 ; petits/moyens locaux ne bougent pas ; (3) **évasion scale avec la capacité** →
  menace **émergente**. Raffine la conjecture ch5 (juste sur le coût, faux sur « structure
  intacte »). Coût API $17.22 (K2.7 $3.72, K3 $13.50), local gratuit. Anti-dérive : 10 macros
  `\FigEvLadder*`, bloc RESULTS "evasion", chapitre 5 boîte MEASURED, tests `test_evasion.py`, build
  608 Ko 0 débord. Journal [[Evasion_Capability_Ladder_2026-08-19]]. **#6 RÉPONDU.**

## Revue externe 2026-08-19 (fond + forme) — addendum, items `RECH-PLAN-002#R1..R11`

Deuxième relecteur externe, lecture page par page du build actuel (102 p), note
fond + forme + score « AI-written ». Analyse de pertinence complète :
[[Revue_Externe_Papier_Fond_Forme_2026-08-19]]. Il n'invente aucun chiffre
(revérifié contre la source, zéro écart). Son attaque est **inférentielle** :
des chiffres justes accrochés à des conclusions qu'ils n'établissent pas.

**Tri en trois seaux, à ne pas re-dériver :**

- **Déjà corrigé dans la source** (il lit une version antérieure à certains
  cycles) : positioning/nouveauté = **#10 fait cycle 2h**, et **ses deux arXiv
  cités (2410.13919, 2605.01247) sont déjà dans `references.bib`** ; marqueur
  PBQ2 déjà `\statuspartial` (pas « met ») ; borne repro déjà en annexe C ;
  sélection 12/72 déjà divulguée en légende (`n=1229/12`).
- **Anticipé par #1 mais exécuté à moitié** (la prose a été adoucie cycle 1, les
  **surfaces de tête** ne l'ont pas été) : verdict PBQ3 `\statusmet~met`
  (`tables.tex:50`) alors que sa légende dit « serving configuration rather than
  the model » et que la cellule montre accuracy 0.3496 **perdant** contre 0.4168 ;
  label Fig 1 « agency recovered, offline » (`00_executive_summary.tex:27`) ;
  « supported null » (jusqu'au titre de section `05_agency.tex:42`) ; « 46.4 σ » ;
  « for free by self-hosting ».
- **Neuf et porteur** : la **contradiction timing = agency vs timing = artefact
  de serving**, ci-dessous R1.

### R1 (PORTEUR, décision opérateur requise) — rétracter « timing = agency »

Le cycle 2b-suivi a monté « timing = agentivité (survit à S1) » au **résumé
exécutif** (headline). Le cycle 2l (évasion) a établi « timing = artefact de
serving » (E0 local métronomique CoV **0.2175** vs API **0.7698**). **Les deux
sont dans le même chapitre 5 et se contredisent.** Ma passe de cohérence a
réconcilié les renvois d'évasion **entre** chapitres, pas cette tension **dans**
le ch5.

La résolution penche du côté du relecteur, et **nos propres données tranchent** :
le ladder S0/S1 sépare le timing parce que l'agent (servi par API) a CoV **1.13**
contre le script local **0.73** ; l'évasion montre qu'un **vrai agent LLM**
self-hosté (E0, qwen 7B local) time à **0.2175**, comme un script. Donc un agent
authentique servi en local est **indistinguable d'un script sur le timing** : le
canal timing lit le **chemin de serving = provenance**, pas l'agentivité. La
survie à S1 écarte « le script est rigide », pas « c'est le serving » (S1 est un
script local, l'agent du ladder est API ; aucun bras ne varie le modèle dans un
même chemin de serving).

Conséquence : **les deux canaux sont de la provenance** (structure = vocabulaire
de construction invariant S0/S1/S2 ; timing = chemin de serving). **Aucun canal
n'isole l'agentivité. Détection d'agentivité = NON RÉSOLUE.** Ce n'est pas un
renversement de la thèse du papier, c'est sa **restauration** : le titre est
*The Detector Was Right for the Wrong Reason* ; c'est le cycle 2b-suivi qui avait
dérivé vers « agency recovered ». **Bloque une décision opérateur** (renverse un
headline déployé) avant toute édition du papier. Surfaces à corriger si validé :
Fig 1, titre + boîte 2 du ch5, résumé exécutif, how-to-read, et résoudre la
contradiction intra-ch5. Zéro chiffre bouge (re-cadrage de label, pas de mesure).

### R2 — verdict PBQ3 `met` -> `partial` + tête honnête

Erreur de verdict, pas de goût. `_tab_pbq_verdicts` (`emit_paper_tables.py`) :
marqueur `\statusmet` -> `\statuspartial`, headline cell portant « accuracy loses
to the constant classifier (0.3496 < 0.4168) » au lieu de l'enterrer en légende,
renommer « attribution of serving configuration; model attribution not
established ». Aligner le titre/prose du bloc PBQ3 ch6. #2 avait fait la prose,
pas le marqueur.

### R3 — PBQ2 prose « speed validated; accuracy unresolved »

Le marqueur table est déjà `partial`. Reste la prose ch6 §6.1 : titre de tête
« speed validated; accuracy unresolved », séparer explicitement chemin LLM (19
décisions, 2 négatifs) du short-circuit (31), présenter kappa 1.0 descriptif avec
sa demi-largeur MC 0.1876 à côté, jamais comme « met ».

### R4 — assainir les statistiques

« supported null » -> « no departure from chance detected » (ou marge
d'équivalence/TOST pré-déclarée si on veut garder le mot) : un IC qui croise 0.5
n'est pas une équivalence. Retirer « 46.4 standard deviations » partout (macro
`\FigPBQthreeCanonicalMacroFz`, 4 usages) -> rapporter p <= 1/(draws+1) + taille
d'effet contre le baseline constant, jamais un z gaussien sur un null par
permutation.

### R5 — « for free by self-hosting » -> mesuré

5+ sites (`05_agency`, `06_other_questions`, `08_defense`, `10_conclusion`,
résumé exécutif). « removes it for free » -> « the timing signal falls
substantially under the local-serving condition », en notant le contrefactuel
manquant (même modèle, API vs local, apparié) + le coût. Ne pas prétendre une
mesure de coût qu'on n'a pas faite.

### R6 — bras forced-tactics (n=6/6) en annexe/mécanisme

Une trace de mécanisme, pas une taille d'effet. Ne pas laisser l'échelle
grey-box hériter visuellement de sa généralité. Sous-section annexe.

### R7 — taxonomie de reproductibilité (annexe B/C)

Quatre étiquettes par résultat : exactement reproductible / recalculable depuis
les matrices publiées / auditable-non-rebuildable / retenu pour la sécurité.
Distingue reproduction et auditabilité (aujourd'hui confondues).

### R8 — figures

Retravailler : Fig 1 (retirer « agency recovered », porter `n=1229/12`),
Fig 1.1 (retirer l'AUC synthétique 0.9995 du comparatif porteur de la première
page -> la déplacer dans le chapitre des pièges), Fig 5.1 (montrer les points
S0/S1 avec IC et n=12/24, pas AUC-vs-null seul). Ajouter : ROC de déploiement
(seuil 25, ancien 13, bande [15,33]), échelle causale S0->S1->S2->vocabulaire
ouvert avec les 2 canaux, PBQ3 famille->exact->canonique vs baselines, chemin de
décision PBQ2 (55 -> 31 short-circuit / 19 LLM). Déplacer Fig 9.2 (puissance MC)
en annexe.

### R9 — de-slop rédaction/forme (aligné « pas d'AI slop »)

Réduire les redites de prose « provenance != agency » de ~7 à 2 (garder
l'identité visuelle 2 couleurs = la thèse) ; raccourcir l'ouverture manifeste du
ch7 à la règle empirique ; retirer les étiquettes de prose autour des boîtes
(« The null is measured ») en gardant les environnements ; retirer le méta-discours
« this book / this chapter » ; dé-tiquer le « not X, but Y ». **Garder les 3
environnements sémantiques** (MEASURED / NOT ESTABLISHED / HYPOTHESIS = de
l'information honnête) ; couper seulement les keyfigs décoratifs sur des nombres
déjà tabulés. « solved problem » (ch7) -> « would look solved under a naive
reading ». Ajouter n/IC par feature aux tables d'AUC par feature (le contrat
l'exige déjà).

### R10 — positioning (déjà fait, vérifier le résidu)

#10 (cycle 2h) a scopé le claim de nouveauté et ajouté 5 primaires vérifiées,
dont les 2 que le relecteur cite. Reste seulement : vérifier qu'aucun autre
chapitre (résumé exécutif, intro) ne garde la version **catégorique** « no one
has done X » ; ch2 est déjà scopé.

### R11 (expérience, optionnel) — le vrai contrôle d'agentivité

Le seul contrôle qui transformerait « agentivité non résolue » en résultat
mesuré : un bras **non-LLM adaptatif à latence de serving appariée** (injecter la
même dispersion que l'API) **et vocabulaire d'outils/payloads ouvert/généré** (pas
un set fixe mélangé). S0-S2 tiennent le vocabulaire fixe et le serving différent ;
R11 tient le serving fixe et ouvre le vocabulaire. C'est un **item de build**, pas
une édition de doc ; à ne pas forcer en autonome (coût, corpus). Sans lui, la
position honnête reste « aucun canal n'isole l'agentivité ».

### Ordre et garde-fous de l'addendum

- **R1 est un fork scientifique** (renverse un headline déployé) : sign-off
  opérateur avant d'éditer le papier. R2-R10 sont des éditions texte/verdict/
  figure sans mesure nouvelle. R11 est un build optionnel.
- Une fois R1 tranché, chemin d'édition papier : R1 -> R2 -> R3 -> R4 -> R5 ->
  R6 -> R7 -> R8 -> R9 ; R10 est un résidu court.
- La chaîne anti-dérive tient : tout passe par artefact -> RESULTS.md -> macros.
  R2/R4 touchent des **générateurs** (`emit_paper_tables.py`, macro `\FigPBQ...`),
  pas des décimales en dur.

## Troisième revue externe 2026-08-19 (vérification post-R1) — items `RECH-PLAN-002#V1..V6`

> **STATUT : V1-V6 APPLIQUÉ 2026-08-19** ([[Application_V1_V6_Coherence_Agentivite_2026-08-19]]).
> Sweep exhaustif -> 3e occurrence trouvée (tableau tiers `03_experiment.tex`).
> Garde durable livrée `tests/test_agency_claim_consistency.py`. Zéro chiffre bouge,
> build 0 débordement, full pytest 3160 passed. Pas de nouveau sign-off (complète R1).

Troisième relecteur externe, lecture page par page du build **publié** (102 p +
`RESULTS.md` sur GitHub). Analyse de pertinence complète :
[[Revue_Externe_Papier_Verification_2026-08-19]]. C'est une **re-revue des
correctifs R1-R11 déjà appliqués**, pas un nouvel axe : elle **valide la direction
R1** (rétraction nuancée « timing = agency ») et **prend en défaut sa propagation
incomplète**. Il n'invente aucun chiffre. Ses 5 findings porteurs sont tous
confirmés présents dans la source ; les 3 premiers sont le **résidu de R1** laissé
dans la couche générée et §5.1, les 2 autres des précisions.

**Constat de fond** : la passe `14ccbff` a reframé le générateur *ladder*
(`pbq1_ladder_report.py`) mais **manqué son frère `pbq1_h2_report.py`**, qui coule
encore « So agency IS detectable on this corpus » dans `RESULTS.md`, plus trois
docs (`CHANGELOG.md`, `CLAUDE.md`, `README.md`). Le papier propre dit « agency is
not established » -> **contradiction sémantique** (invisible aux tests de style).
La position R11 reste exacte et **aucune mesure ne bouge** : le timing est réel,
survit à longueur (R11a) + serving (R11b `0.7694`), mais l'agentivité n'est **pas
établie** et le mécanisme n'est **pas identifié**.

### V1 (CRITIQUE, « the single most important change ») — supprimer la contradiction à la source

`scripts/pbq1_h2_report.py:144-169` (bloc `reading`) porte le cadrage pré-ladder
sur ses **3 volets** : structure « a planner that varies its actions » -> vocabulaire
de construction **fixe** invariant S0/S1/S2 = provenance ; timing « inference latency
it does not control ... intrinsic » -> **se sépare et survit aux 2 contrôles
(longueur + serving), mécanisme non résolu** ; conclusion « So agency IS detectable
on this corpus, for the first time in PBQ1 » -> **le composite est un null, un
classifieur sépare les bras offline, l'agentivité n'est PAS établie**. Puis
régénérer `data/pbq1_h2_report.json` (inputs **gelés commités**, zéro mesure neuve ;
si le script est `--pull`-only, le faire **read-only** sur le VPS) -> `RESULTS.md`
via `emit_results_block.py`. Corriger la même phrase en prose : `CHANGELOG.md:24`,
`CLAUDE.md:117`, `README.md:72`. Rebuild PDF. **Livrer le garde-fou durable** : un
test de cohérence inter-surfaces du verdict d'agentivité (readings générateurs <->
RESULTS.md <-> chapitres <-> docs : aucun « is agency »/« is detectable », tous
« not established / mechanism unresolved »). Couvre findings #1 + #3.

### V2 (HAUT) — §5.1 : le contrôle apparié n'est pas « only the operator »

`05_agency.tex:31-32` « so that only the operator behind the traffic differs » et
`:38` « Every provenance mark ... is held constant here » sur-vendent : le **chemin
de serving diffère** (agent API vs script local), et c'est ce que le null-planner
(§5.4) contrôle séparément. Cible : « campaign, target, HTTP surface, recording
pipeline and session length held fixed; the serving path still differs and is
controlled separately (null-planner, §5.4) » ; « The major provenance and
campaign-shape marks ... are held constant; the serving path is not ». La passe R1
avait reframé la boîte agency du ch5, pas §5.1. Vérifier que §5.1 et §5.4 ne se
contredisent plus sur la force du contrôle. Finding #2.

### V3 (HAUT) — discipline de langage timing partout

Réserver « inference latency » à la boîte `hypothesis`. Ailleurs (générateur V1 +
prose chapitres + RESULTS) : « serving/inference dynamics » / « a residual timing
signal » / « mechanism unresolved ». Grep « inference latency », « does not
control », « intrinsic », « for free » sur chapitres + générateurs + RESULTS. Garder
la reco défenseur ch8 (logger la série d'intervalles par action) mais la re-justifier
« le signal existe et peut servir », pas « son mécanisme d'agentivité est isolé ».
Finding #3 ; recoupe le résidu R5.

### V4 (MOYEN) — table 8.1 : « testé » != « établi »

`08_defense.tex:40` « holds across randomized and adaptive scripts; only a frontier
model blurs it » -> « held across the tested randomized and adaptive scripts; only
the tested frontier tier blurred it » ; ajouter « open-vocabulary control unrun » à
la cellule de risque. Petit, faible risque. Finding #4.

### V5 (MOYEN) — marqueur PBQ1 `met` en deux temps

`tables.tex:48` PBQ1 = `\statusmet~met` (généré par
`emit_paper_tables._tab_pbq_verdicts`). « met » est **défendable** (PBQ1 = distinguer
l'agent des autres sources de trafic, EST met) mais invite au raccourci vers
l'agentivité. Cible recommandée : marqueur **deux-temps** (MET, séparation vs
commodity / NOT ESTABLISHED, mécanisme d'agentivité), comme R2 l'a fait pour PBQ3
dans le même générateur. Maj des comptes de marqueurs dans `test_paper_tables`.
Alternative : garder `met` scopé « détection » en s'appuyant sur le texte de cellule
qui dit déjà « timing-variance features separate at 0.8608 offline ». Finding #5.

### V6 (BAS, craft) — résidus de-slop (surtout déjà dans R9)

(a) `07_evaluation_traps.tex:50` « On its face the composite area is a solved
problem » -> « would look solved under a naive reading » (cible R9, vérifier/fermer) ;
(b) « each number was wrong in the flattering direction » -> « misleading in the
flattering direction » (grep la phrase) ; (c) trim borné des redites « provenance,
not agency » après ch5 + du méta-discours « Chapter X shows/owns/locates » (garder
les renvois qui pointent une preuve, garder les 3 environnements de verdict) ;
(d) **OPTIONNEL** design : démotion visuelle des extraits JSON bruts des pages de
preuve triage (panneau secondaire) -> couche `listings.tex`, à différer hors d'un
vrai passage design. Cosmétiques.

### Ordre, sign-off et garde-fous de V1-V6

- **Pas de nouveau sign-off** : contrairement à R1 (fork qui renversait un headline
  déployé), V1-V6 **complètent une décision déjà approuvée** (R1 appliqué) et
  n'ajoutent **aucune mesure**. Cycle éditorial normal, **un seul push**.
- Ordre : V1 (à la source, porte le test de garde) -> V2 -> V3 -> V4 -> V5 -> V6.
- V1/V5 touchent des **générateurs** (`pbq1_h2_report.py`, `emit_paper_tables.py`),
  la chaîne anti-dérive tient (artefact -> RESULTS.md -> macros, jamais une décimale
  en dur). **Aucun chiffre publié ne bouge** (re-cadrage de label + prose).
- Pré-vol : vérifier le chemin de régénération de `pbq1_h2_report.json` ; régénérer
  `RESULTS.md`/`tables.tex` **avec TOUS les artefacts présents** (sinon des tables
  disparaissent en silence, piège déjà connu).

## Note de garde

Rien ici ne change une mesure publiée. La phase 2 dégrade des claims, ajoute des
contrôles, et re-présente ; elle ne « corrige » aucun chiffre existant. Toute
nouvelle mesure passe par la chaîne artefact -> RESULTS.md -> macros (jamais une
décimale en dur), et tout re-run qui touche un chiffre publié régénère RESULTS.md
avec **tous** les artefacts présents. **R1 (rétracter timing = agency) ne change
aucune mesure non plus : c'est un re-cadrage de label ; le 0.8608 reste, sa
lecture passe d'« agentivité » à « signal lié au chemin de serving que le score
déployé jette ».**
