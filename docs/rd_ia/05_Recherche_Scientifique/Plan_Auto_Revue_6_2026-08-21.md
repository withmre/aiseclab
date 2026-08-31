---
type: plan
date: 2026-08-21
status: exécuté
id: RECH_PLAN_004
tags:
- papier
- auto-revue
- pbq1
- power-analysis
- reporting
- coherence
parent: Index_Recherche
---

# Plan d'action, auto-revue du livre blanc (6e revue, conduite en interne), 2026-08-21

> **EXÉCUTÉ le 2026-08-21** (#1 à #12), journal [[Execution_RECH_PLAN_004_2026-08-21]].
> `#1` et `#2` se sont révélés être la répétition de `RECH-PLAN-003#2` (bonne
> incohérence, mauvaise raison : les chiffres étaient justes, correction =
> divulgation). `#12` a inversé `behaviour_space_separates` False -> True sans
> renverser le no-recrutement. `pytest` 3280 passed, papier compile.

Backlog rangé issu de la **première revue conduite par nous-mêmes** et non par une
IA externe : lecture intégrale de `RESULTS.md`, recalcul direct des chiffres, plus
une passe adversariale multi-agents (22 agents, chaque finding re-vérifié contre le
nombre exact du fichier). Citer les items comme `RECH-PLAN-004#N`. Ne pas
re-dériver ce plan, l'amender.

**Verdict** : le fond tient, l'honnêteté sur les nulls est exemplaire, aucune des 4
PBQ n'est sur-vendue. **Mais l'auto-revue a trouvé une incohérence interne HAUTE
que les 5 revues externes et l'audit de readiness avaient manquée** : l'analyse de
puissance modélise l'agent *en dessous* de l'humain alors que la section
discrimination le *mesure au-dessus*. C'est le seul correctif de fond ; le reste
est de la propreté de reporting.

## Ce qui a été vérifié avant d'écrire ce plan

| Finding | Statut après vérification directe |
|---|---|
| Power-sim contredit l'AUC apparié mesuré | **CONFIRMÉ 2x (agents indépendants) + vérif directe.** `data/power_analysis_inputs.json` porte `behaviour_space_point_estimates = {ai_mean: 47.0, human_mean: 50.0}` (tiré le 2026-08-06, source « RECH-PLAN-001 three facts »). La section discrimination mesure canal apparié AI médiane **59** vs humain **47**, **AUC 0.7624** (agent au-dessus). L'estimation 47/50 est **héritée** et contredit la mesure actuelle. |
| burstiness ≡ CoV | **CONFIRMÉ.** B=(σ−μ)/(σ+μ), CoV=σ/μ, **Spearman = 1.000000** sur 1439 cas complets. MAIS missingness différente : burstiness manquante sur **420 sessions IA de plus** que CoV -> AUC H1 différentes (0.6089 vs 0.511) = artefact d'échantillon, pas deux features. `RESULTS.md` ne divulgue nulle part l'identité. |
| mean depth 0.89 | **CONFIRMÉ.** Les 6 couvertures (1,1,0.836364,1,0.690909,1) font 0.9212, pas 0.89. |
| « 0.4364 of matched alerts » | **CONFIRMÉ.** 0.4364 = 24/55 (toutes) ; matched = 50 -> devrait être « of all 55 alerts ». |
| commodity deux tailles | **PLAUSIBLE.** 8319/1627 (op-point) vs 7307/1859 (H1) ; probablement deux snapshots, non daté dans le texte. |
| op-point AUC 1.0 = artefact de provenance | **CONFIRMÉ (jugement), incohérence RÉFUTÉE.** Score plein vs commodity sans les 7 features agent-only. Le fichier le cadre correctement (« does not answer PBQ1 ») -> pas de fix obligatoire, juste un rappel. |
| brief « lire chaque aire contre 0.9448 » | **CONFIRMÉ que le BRIEF a tort, pas le papier.** 0.9448 est la baseline d'une seule comparaison (calibration synthétique). Aucune action côté papier. |
| PBQ4 no_arm_tested_evasion contredit l'évasion | **RÉFUTÉ.** Questions différentes. |
| null-planner « filé comme un null » | **RÉFUTÉ.** Le fichier dit « signal réel, mécanisme non résolu ». |

## Le défaut de fond, nommé

L'analyse de puissance qui justifie « ne pas recruter d'humains » **suppose son
propre résultat** : elle modélise l'agent à `Normal(mean=47)` contre humain `50`
(AUC implicite ~0.44, agent en dessous), alors que le même document mesure le canal
apparié à **0.7624** (agent au-dessus, médiane 59 vs 47) et que le point d'opération
cite « 0.76 at n=2 ». Trois surfaces disent agent au-dessus (~0.76) ; **une seule**
modélise agent en dessous et porte la conclusion « power falls / sample size is not
the lever ». Si l'on modélisait à l'effet observé, la puissance **monterait** avec n.

**Garde impératif sur le correctif #12** : le fix **ne renverse PAS** la position
« pas de recrutement humain » (voir [[feedback_no_human_recruitment]]). PBQ1 est
répondu par H1/H2 sans humain ; le tier humain est un case study. Ce qu'on retire,
c'est **l'argument faux** (« recruter n'augmente pas la puissance »), pas la
décision. On repose la décision sur ce qui tient : PBQ1 est réglé par H1/H2, aucun
chiffre publié ne dépend du tier humain, et le taux de FP humain est honnêtement
rapporté comme non borné à n=2. La bonne formulation : « le canal apparié montre une
séparation de 0.7624 non confirmée à n=2 ; un échantillon humain plus large la
*résoudrait*, mais PBQ1 ne repose pas sur le tier humain, donc c'est une **lacune de
données assumée**, pas un levier jugé inutile. »

## Tier 1, erreurs de fait, exécutables immédiatement (générateur, zéro mesure)

**#1. Recalculer `mean depth` PBQ2.** `U 7 / C 2`. `RESULTS.md:581` dit 0.89, la
table (585-590) fait 0.9212. Corriger le calcul dans le générateur, ou expliciter
le masque d'applicabilité par alerte qui donnerait 0.89. Chiffre généré, à corriger
à la source.

**#2. Corriger le label « of matched alerts ».** `U 6 / C 1`. `RESULTS.md:548` :
« Retrieval ran on 0.4364 of matched alerts » ; 0.4364 = 24/55 = fraction de
**toutes** les alertes, pas des matched (50). Remplacer « matched alerts » par
« all 55 alerts ». Générateur.

**#3. « tool-sequence entropy exactly 0 ».** `U 5 / C 1`. `RESULTS.md:254` : faux
pour 12/72 sessions scriptées (jusqu'à 0.25), médiane 0. Passer à « 0 for 60 of the
72 scripted sessions, median 0 ». Générateur.

**#4. En-tête H2 « active threshold ».** `U 5 / C 1`. `RESULTS.md:232` : « At the
active threshold, every class is flagged » avec le corps qui utilise 13, alors que
le seuil **actif** déployé est 25. La conclusion (100 % flaggé) tient aux deux
seuils. Reformuler l'en-tête en « at the threshold in force when this was measured
(13) ». Générateur.

**#5. AUC real-negatives à n=2, fausse précision.** `U 6 / C 2`. `RESULTS.md:42,45` :
0.9943 et 0.9819 à 4 décimales sur **2** négatifs, **sans IC**, alors que la
discipline du fichier exige un IC bootstrap sur chaque aire. Arrondir à la précision
que 2 points permettent + IC, ou remplacer par « les 2 humains se classent sous la
masse agent à ce seuil, n=2 ». Générateur.

**#6. « what behaviour actually buys » dans une section not-publishable.** `U 5 / C 2`.
`RESULTS.md:54` tire l'inférence 0.9995−0.9448 dans un bloc que le fichier marque
« AUC is not publishable » (négatif synthétique). Reformuler en illustratif, ou
déplacer vers une comparaison publiable. Générateur.

## Tier 2, disclosure et cohérence (générateur + prose, zéro mesure sauf #9)

**#7. Divulguer burstiness ≡ CoV et corriger le sur-comptage.** `U 8 / C 4`.
**L'item de disclosure le plus important.** Ajouter dans `RESULTS.md` (blocs H1 et
H2) une note : `burstiness` et `coefficient_of_variation` sont rang-équivalentes
(Spearman 1.0, B=(σ−μ)/(σ+μ) ⇔ CoV=σ/μ), donc **une quantité, deux noms**.
Conséquences à corriger : « 4 scale-free shared features » -> **3** indépendantes ;
« 6 features separate » -> **5** indépendantes ; et surtout **afficher le `n` fini
réel par ligne** dans la table H1 (Control one), parce que burstiness a 420 valeurs
manquantes de plus que CoV côté agent, ce qui rend leur AUC différentes (0.6089 vs
0.511) au **même `n 1229/308`** affiché, qui ne peut pas être juste pour les deux.
Générateur + éventuellement une ligne d'appendice.

**#8. Dater les deux snapshots commodity.** `U 6 / C 3`. `RESULTS.md:137` (op-point,
8319/1627) et `RESULTS.md:184-187` (H1, 7307/1859) nomment la même classe vivante à
deux tailles. Ajouter la date de snapshot à côté de chaque compte et une phrase
« même classe vivante, deux instants » pour qu'un lecteur sache qu'il ne s'agit pas
de deux mesures contradictoires. Générateur.

**#9. IC sur le null de rythme agent.** `U 6 / C 3`. `RESULTS.md:277` et 671-674 :
« could not obey a prompt to stop pausing » (22888 vs 22894 ms, p 0.789) est écrit
**sans IC sur la différence** -> lu comme une équivalence. Calculer un IC bootstrap
sur la différence de rythme (offline, gratuit) et l'attacher, pour en faire un null
**borné** (« la différence de rythme est bornée à ±X ms »). Mesure légère.

**#10. Clarifier le label du plafond commodity.** `U 4 / C 1`. `RESULTS.md:143` :
« commodity ceiling (p99 = 15) » à côté de « nothing scores between 15 and 33 » et
« FPR at 13 = 3.85% ». Réconciliable (le max commodity = 15), mais « p99 » induit en
erreur à côté d'un « rien au-dessus de 15 ». Dire « max commodity = 15 (p99 aussi
15) ». Générateur.

**#11. Coller un rappel de provenance au chiffre vitrine op-point.** `U 5 / C 2`.
`RESULTS.md:138,140` : AUC 1.0 / FPR 0.05 % est un artefact de provenance (score
plein vs commodity sans les 7 features agent-only). Déjà cadré (« does not answer
PBQ1 ») ; ajouter au tableau lui-même une note « perfection portée par la
missingness, pas par le comportement » pour blinder le chiffre le plus cité hors
contexte. Optionnel.

## Tier 3, le vrai correctif (analyse)

**#12. Réparer l'analyse de puissance comportementale et retirer l'argument faux.**
`U 10 / C 6`. **L'item porteur.**
- Recomputer `behaviour_space_point_estimates` (`data/power_analysis_inputs.json`)
  depuis les données **actuelles** du canal apparié (la source de la section
  discrimination), au lieu de l'estimation héritée 47/50 (RECH-PLAN-001,
  2026-08-06). Relancer `scripts/pbq_power_analysis.py`.
- La sim modélisera alors l'agent à l'effet mesuré (~59 vs ~47) ; la puissance
  **montera** avec n. **Retirer** de `RESULTS.md` (§ « What this corpus can
  resolve ») et du chapitre limites les phrases « Power there falls as n grows »,
  « recruiting operators does not raise the behaviour-space power », « sample size
  is not the lever », et « a difference that is not there ».
- **Reformuler** vers la position honnête (voir garde ci-dessus) : lacune de
  données assumée, pas levier inutile. Propager à `CLAUDE.md` et à la mémoire
  ([[feedback_no_human_recruitment]] reste valide : on ne recrute toujours pas,
  mais pour la bonne raison).
- Vérifier ensuite que `separation_power_behaviour_space` et la section
  discrimination racontent la **même** histoire du même canal.

## Tier 4, accepté sans action

- **M5, le brief a tort, pas le papier** : « lire chaque aire contre 0.9448 » est une
  sur-généralisation du prompt de revue ; `RESULTS.md` scope correctement 0.9448 à
  la calibration synthétique. Rien à corriger.
- **Les 4 statuts PBQ sont corrects** : PBQ1 deux-temps (détection oui, agentivité
  non), PBQ2 partiel (vitesse oui, justesse non), PBQ3 partiel (attribution
  confondue au serving), PBQ4 non répondu (vacuous/not_complied). Aucune n'est
  sur-vendue.
- **Le résidu timing « non résolu »** : jugement, pas erreur. Le canal a survécu à
  4 contrôles (longueur, serving, multi-modèle, open-vocab) ; le classer provenance
  n'est pas forcé, mais l'inverse non plus. Laisser « non résolu ».

## Ordre d'exécution

1. **#1-#6** ensemble : erreurs de fait, un cycle générateur, aucune mesure, aucun
   chiffre mesuré ne bouge (sauf les faux, corrigés).
2. **#7-#11** ensemble : disclosure et cohérence ; #9 ajoute un IC (mesure légère
   offline).
3. **#12** ensuite : recompute des estimations comportementales + re-run de la
   power-sim + reformulation propagée. **Garde** : ne pas renverser la position
   no-recrutement ; corriger l'argument, pas la décision.

Aucun de ces items ne demande de budget API ni de nouvelle étude live. Tout se
régénère depuis les artefacts existants, sauf #12 qui recompute une entrée
déterministe et re-run une sim Monte Carlo locale.
