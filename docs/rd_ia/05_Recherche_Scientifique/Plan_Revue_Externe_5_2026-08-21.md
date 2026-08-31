---
type: plan
date: 2026-08-21
status: exécuté
id: RECH_PLAN_003
tags:
- papier
- revue-externe
- pbq1
- provenance
- agentivite
- reporting
parent: Index_Recherche
---

# Plan d'action, 5e revue externe du livre blanc, 2026-08-21

Backlog rangé issu de la 5e revue externe (prompt + `RESULTS.md` fournis, PDF
non fourni). Citer les items comme `RECH-PLAN-003#N`. Ne pas re-dériver ce
plan, l'amender.

Le brief exact remis au relecteur est conservé tel quel dans
[[Revue_Externe_5_Brief_2026-08-21]] : ce plan affirme à plusieurs endroits ce
que la revue pouvait et ne pouvait pas voir, et ce fichier est la preuve de
cette affirmation.

**Verdict du relecteur** : ne pas rejeter, demander une révision ciblée avant
diffusion. Le noyau négatif est solide ; la formulation positive
« provenance plutôt qu'agentivité » est plus forte que ce que les contrôles
identifient causalement.

## Ce qui a été vérifié avant d'accepter la revue

Le relecteur n'avait que `RESULTS.md`. Ses deux findings factuels ont été
**confirmés dans les artefacts sources**, et deux de ses lectures ont été
**précisées** parce qu'il ne pouvait pas voir le papier.

| Finding | Statut après vérification |
|---|---|
| `n` 1319/12 contre 1229/12 | **CONFIRMÉ.** `pbq1_agency_report.json` donne `n_ai=1229` pour `timing_variance` (AUC 0.8608) ; `pbq1_timing_missingness_report.json` donne `complete=1319` sur `n=1859`. Les deux nombres sont vrais mais désignent des choses différentes : 1319 franchissent le plancher de l'estimateur, la bande `[5, 90]` du classifieur en retire 90 de plus. La phrase qui attribue 1319 à « the offline timing separation » est **fausse**. |
| kappa `met` contre « cannot be evaluated » | **CONFIRMÉ, mais localisé.** L'incohérence est dans le **tableau KPI de `RESULTS.md`** (ligne 500, `Cohen's kappa | 1.0 | > 0.7 | met`) face à la ligne 486. Le **papier est déjà correct** : la table des verdicts porte `\statuspartial` et sa légende dit « PBQ2's speed is validated; its accuracy is not ». Le relecteur a supposé le contraire faute de PDF. |
| Pseudo-réplication au niveau session | **DÉJÀ TRAITÉ**, `09_limits.tex:106-115` : les intervalles session-level sous-estiment l'incertitude configuration-level, et un rééchantillonnage clusterisé est nommé comme ce que ce corpus ne permet pas. Reste à porter la borne **au point de la revendication timing**, pas seulement au chapitre limites. |
| « provenance, not agency » causal | **CONFIRMÉ ET PRÉCISÉ.** La formulation la plus forte n'est pas dans le chapitre 5, qui est déjà prudent, mais dans le **README** (« separates **provenance, not agency** ») et la **conclusion** (« What production measures today is provenance », dans une boîte `MEASURED`). **Quatrième occurrence du même défaut** : le chapitre est plus prudent que son titre. |
| Contrôle open-vocabulary manquant | **CONFIRMÉ, et déjà nommé par le papier lui-même** comme le prochain contrôle. Le relecteur le classe comme le contrôle qui changerait le plus la lecture, ce qui rejoint l'analyse interne. |
| PBQ2 sur-interprétable, PBQ4 non testé, humains n=2 | **DÉJÀ TRAITÉS**, le relecteur le reconnaît et les exclut de son top 3. Aucune action. |

## Le défaut de fond, nommé

Le chapitre dit « voici l'inférence et voici le contrôle qui la testerait » ;
le titre, le README et la conclusion disent « voici le mécanisme ». C'est le
**même défaut que les tracks R1 et V1-V6** : le garde
`test_agency_claim_consistency` interdit des **sous-chaînes littérales**
interdites, il ne détecte pas une **assertion causale plus forte que le
chapitre qu'elle résume**. Toute correction ci-dessous doit s'accompagner d'un
garde qui attrape la classe, pas l'occurrence.

## Tier 1, erreurs de fait, exécutables immédiatement

**#1. Corriger l'attribution du `n` timing (1319 contre 1229). FAIT 2026-08-21.**
`U 9 / C 2`. La phrase fautive est **générée** : corriger
`scripts/emit_results_block.py`, pas `RESULTS.md` à la main. Formulation
correcte : la séparation est publiée à `1229 / 12` ; `1319` des `1859` sessions
agent franchissent le plancher de l'estimateur, et la bande du classifieur en
retire 90 de plus. Vérifier ensuite si le chapitre 5 hérite de la même phrase.
Aucun chiffre mesuré ne bouge.

**#2. Le verdict kappa dans le tableau KPI de `RESULTS.md`. FAIT 2026-08-21,
avec une raison différente de celle écrite ici.**
`U 8 / C 2`. Rédaction initiale de l'item : passer `met` à `unmeasurable` en
citant la demi-largeur Monte Carlo 0.1876 à la cible 0.70.

**Cet argument ne tient pas, et l'item a été amendé à l'exécution.** Une
demi-largeur de 0.1876 fait une largeur pleine de 0.3752, contre une distance
cible-à-hasard de 0.70 : l'intervalle n'est donc pas « plus large » que cette
distance. Et une observation de 1.0 sans **aucun** désaccord n'est pas ce que
produit un kappa vrai proche de 0.70 à `n = 55` (3,2 écarts-types), donc le
corpus borne bien kappa **au-dessus** de la cible ; la règle de trois donne
même un plancher autour de 0.90. Publier « on ne peut pas évaluer » aurait été
une seconde erreur de fait à la place de la première.

**La vraie limite est d'identification, pas de précision** : l'annotateur qui
note l'accord est celui qui a **écrit les étiquettes**. Le chiffre mesure donc
une auto-cohérence, pas un accord entre annotateurs indépendants, qui est la
quantité sur laquelle la cible a été écrite. C'est exactement ce que le
**chapitre 6 disait déjà** (lignes 67-72), et l'alignement se fait donc vers le
papier, pas contre lui. Cellule de verdict :
`**not independent** (one annotator, who authored the labels)`.

Deux phrases fausses ont été corrigées au passage, une de chaque côté :
`RESULTS.md` affirmait « an interval wider than the distance between the target
and chance agreement, so the KPI cannot be evaluated in either direction », et
la boîte `notmeasured` de `06_other_questions.tex` affirmait « carrying a
half-width that spans the target » (un intervalle autour de 1.0 ne couvre pas
0.70). Les deux attachaient à une observation au plafond une demi-largeur
calculée **sur la cible**.

**#3. Garde anti-récidive sur les `n` contradictoires. FAIT 2026-08-21.**
`U 8 / C 4`. Un test qui échoue quand un même résultat publié porte deux
valeurs de `n` différentes dans `RESULTS.md`. C'est exactement la classe
d'erreur que #1 illustre et que la chaîne de génération ne couvre pas : elle
garantit qu'un chiffre vient d'un artefact, pas qu'il est attribué au bon
résultat.

Livré comme `tests/test_results_sample_size_attribution.py`, **deux règles de
classe** et non deux garde-occurrences :
1. une taille d'échantillon écrite en prose doit être une paire qu'**un seul
   enregistrement d'artefact porte ensemble**. `1319 / 12` n'est portée par
   aucun : les deux nombres vivent dans deux fichiers différents. La paire est
   formée par nœud de dictionnaire, jamais entre nœuds, parce que
   l'affirmation testée est « ces deux nombres décrivent la même mesure ».
2. un même AUC doit porter le même `n` dans **toutes** les tables du document.

Le vocabulaire de clés exclut délibérément `iterations` et `folds` : un
vocabulaire permissif accepterait n'importe quelle coïncidence et reviendrait à
n'avoir aucun garde. Une prose qui écrit `27/34` (des features, pas des
sessions) n'est pas lue comme une taille d'échantillon, faute du marqueur `n`.

## Tier 2, force des affirmations, sans nouvelle mesure

**#4. Reformuler le null 0.522. FAIT 2026-08-21.**
`U 7 / C 2`. Remplacer « no separation rather than a power failure » par une
formulation qui dit ce que l'intervalle exclut et ce qu'il tolère : aucune
séparation détectée, l'intervalle exclut les effets larges mais reste
compatible avec une séparation modeste jusqu'à environ 0.59, et ce n'est pas
un test d'équivalence. Le « not a proof of equivalence » déjà présent atténue,
il ne suffit pas. Générateur + chapitre 5 + how-to-read.

**#5. Aligner le titre, le README et la conclusion sur le chapitre.
FAIT 2026-08-21, et la racine etait ailleurs.**
`U 10 / C 5`. **L'item le plus important du plan.** Trois surfaces affirment le
mécanisme là où le chapitre affirme l'inférence.
- `README.md` : « separates **provenance, not agency** » devient une
  formulation négative verrouillée, du type « sur ce corpus le score déployé
  n'est pas une mesure valide de l'agentivité ; sa séparation d'avec le trafic
  commodity ne suffit pas à la lire comme détection d'un planificateur ».
- `10_conclusion.tex` : « What production measures today is provenance » sort
  de la boîte `MEASURED` ou se reformule en ce qui est mesuré, à savoir que le
  composite ne sépare pas l'agent de son jumeau scripté.
- `05_agency.tex` : « the structural channel reads that construction
  vocabulary » se marque comme l'inférence qu'elle est, avec le contrôle qui
  l'identifierait nommé dans la même phrase.
**Distinguer les deux cas** : « la séparation d'avec le commodity est portée
par la provenance » reste soutenue, par la missingness et la forme de campagne
qu'un scanner à requête unique ne peut pas produire. C'est la lecture du canal
**structurel contre scripts** comme « vocabulaire de construction » qui est une
hypothèse non identifiée.

**#6. Porter la borne de pseudo-réplication au point de la revendication.
FAIT 2026-08-21, et le fait est plus net que l'énoncé.**
`U 7 / C 3`. Le chapitre 9 le dit ; la revendication timing 0.8608 ne le dit
pas. Ajouter au point d'énoncé que les 12 négatifs ne sont pas 12
implémentations indépendantes d'une automation mais 12 sessions d'**un seul**
script, et que l'intervalle est session-level.

**#7. Étendre le garde de cohérence inter-surfaces. FAIT 2026-08-21.**
`U 8 / C 5`. `test_agency_claim_consistency` scanne des sous-chaînes
interdites. Ajouter une règle qui attrape la **classe** : toute surface
résumée (README, résumé exécutif, conclusion, table des verdicts) qui affirme
un mécanisme doit porter le marqueur d'incertitude que porte le chapitre
correspondant. Piste concrète : interdire les formes assertives du mécanisme
(« measures provenance », « reads construction vocabulary », « provenance, not
agency ») hors des chapitres qui les qualifient dans la même phrase.

## Tier 3, la mesure qui manque

**#8. Le bras scripté à vocabulaire ouvert. FAIT 2026-08-21.**
`U 10 / C 7`. Le contrôle qui changerait le plus la lecture, selon la revue
externe **et** selon le papier lui-même. Script **non-LLM**, apparié en
longueur, même cible, mêmes outils, **même chemin de serving** que le
null-planner (un appel API réel entre actions, pour que le canal timing reste
comparable), mais qui **génère** de nouveaux payloads et arguments à partir des
réponses observées au lieu de rejouer un répertoire écrit.

Trois issues, toutes informatives :
- l'AUC structurel **s'effondre** : la lecture « vocabulaire de construction,
  donc provenance » est fortement renforcée et #5 peut se durcir ;
- il **reste élevé** : la thèse actuelle devient nettement moins crédible, la
  structure porterait une signature liée au processus de planification ;
- le **timing reste séparé** en plus : la question d'agentivité devient
  sérieuse et le papier change de conclusion.

Contraintes à respecter : réutiliser `attacker/scripted_attacker.py` et le
`null_planner` existants plutôt que d'écrire un troisième harnais ; isoler le
bras sous son propre `actor_type` (le précédent `scripted_s1` a été pollué une
fois par un bug de persistance) ; ne rien pousser pendant l'étude, un deploy
recrée le conteneur attaquant. Budget attendu du même ordre que le
null-planner sept modèles, à chiffrer avant lancement.

## Tier 4, accepté sans action

- **PBQ2** : le relecteur confirme que « speed validated, accuracy not
  established » est la bonne formulation. Le seul résidu est #2, un verdict de
  tableau.
- **PBQ4** : bras instruits `vacuous` et `not_complied`, bras forced-strategy
  minuscule ; la discipline du texte est jugée correcte.
- **Humains n=2** : explicitement hors du top 3 du relecteur, parce que le
  document les exclut correctement de ses conclusions. Confirme la position
  interne : ce n'est pas un levier.

## État d'exécution

| Tier | Items | État |
|---|---|---|
| 1, erreurs de fait | #1, #2, #3 | **FAIT 2026-08-21**, #2 amendé à l'exécution |
| 2, force des affirmations | #4, #5, #6, #7 | **FAIT 2026-08-21**, #5 et #6 ont trouvé plus que leur énoncé |
| 3, la mesure qui manque | #8 | **FAIT 2026-08-21** : structurel chute 0.9825->0.7608 (LARGELY COLLAPSES), timing survit 0.8389 |
| 4, accepté sans action | PBQ2, PBQ4, humains | sans objet |

Leçon du tier 1, à garder pour les suivants : **un item de ce plan est une
hypothèse, pas une consigne**. #2 nommait la bonne incohérence et la mauvaise
raison, et l'appliquer tel quel aurait remplacé une erreur de fait par une
autre. Vérifier l'arithmétique de chaque item avant de l'exécuter.

Ce que le tier 2 a trouvé au-delà de son énoncé, et qu'il ne faut pas
re-dériver :

- **La racine de #5 est `paper/INSTRUCTIONS.md`.** Le contrat qui lie le papier
  portait la thèse assertive (« organized around one opposition (the deployed
  score separates provenance, not agency) ») et accordait à cette phrase une
  **exemption** dans la liste des tournures bannies. Tout chapitre écrit sous ce
  contrat en héritait. La thèse est maintenant l'opposition entre deux
  comparaisons mesurées, et `provenance, not agency` est interdite.
- **Le chapitre 5 portait une affirmation plus forte que celle signalée** :
  « rather than **the planning the timing channel reads** ». La revue le jugeait
  déjà prudent ; il affirmait le mécanisme du canal timing en subordonnée.
- **Les 12 négatifs sont une seule chaîne d'outils, pas un seul script.** Six
  variantes S0 tournent (longueurs 10, 6, 6, 5, 6, 5) ; les 12 sessions qui
  portent le Hurst sont toutes à 10 itérations et `scripted_full_ptes` est la
  seule variante à chaîne de 10.
- **Le garde de #7 doit exiger le qualificatif dans la MÊME proposition.** Une
  fenêtre de phrases voisines absout les deux défauts expédiés, parce que chacun
  voisinait une phrase prudente portant sur une autre affirmation. Le découpage
  inclut le point-virgule, sans quoi le défaut de la conclusion passe.
- **Les artefacts H2 et ladder se régénèrent à l'identique** depuis leurs
  entrées commitées (graine fixe). C'est ce qui rend sûre la correction d'une
  prose gelée dans un JSON : régénérer ne peut pas déplacer un chiffre, et le
  diff champ par champ le prouve.

## Ordre d'exécution

1. **#1, #2, #3** ensemble : erreurs de fait plus leur garde, un seul cycle,
   aucune mesure, aucun chiffre publié ne bouge.
2. **#4, #5, #6, #7** ensemble : track éditorial sur la force des
   affirmations, avec le garde de classe en même temps que les corrections
   qu'il protège.
3. **#8** ensuite, en cycle de recherche, avec autorisation explicite de budget
   et vérification qu'aucune étude ne tourne.

**Ne pas attendre #8 pour faire #5.** La tentation est d'économiser un passage
sur les mêmes surfaces en figeant la formulation une seule fois, après le
verdict du bras open-vocabulary. C'est le mauvais arbitrage : le PDF est
**déjà publié**, l'affirmation trop forte est donc **live maintenant**, et #8
demande un budget, une conception et un cycle de recherche. On ne laisse pas
une sur-affirmation connue en place en attendant une expérience.

L'ordre correct est donc : corriger vers ce qui est su aujourd'hui, puis
renforcer plus tard si #8 le mérite. Si le bras open-vocabulary fait s'effondrer
l'AUC structurel, la formulation pourra se durcir dans un second passage, et ce
passage-là sera une **amélioration gagnée**, pas la réparation d'une dette.
