---
type: plan
date: 2026-08-22
status: exécuté
id: RECH_PLAN_006
tags:
- papier
- revue-externe
- coherence
parent: Index_Recherche
---

# Plan d'action, 6e revue externe du livre blanc (revue IA tierce), 2026-08-22

> **EXÉCUTÉ le 2026-08-22.** Une IA tierce a rendu une revue de ~29 sections.
> Chaque point a été **vérifié contre HEAD** (workflow 5 lentilles) avant d'entrer
> ici, selon la règle « un point de relecteur est une hypothèse, pas une
> instruction ». Résultat : sur 19 points extraits, **6 déjà traités**, **1
> rejeté** (conflit de contrat), **3 = décision opérateur / expérience**, **9
> corrigés**. La revue lisait une version antérieure à `415b41f` : plusieurs de
> ses demandes étaient déjà satisfaites. Citer les items `RECH-PLAN-006#N`.

## Contexte

Revue externe transmise par l'opérateur (« prends chaque point pour un plan
d'action, corrige en profondeur »). Le verdict global du relecteur : fond mûr,
méthodologie sérieuse, publiable comme white paper technique après passe ciblée ;
pas encore prêt pour peer-review (dispositif expérimental unique, timing sur 12
sessions d'une seule implémentation). **Aucune grosse incohérence cachée
trouvée** par le relecteur lui-même, ce qui confirme la solidité du fond.

## Corrigés (9)

- **#R6-01 (real_gap, corrigé)** « the null is supported, not underpowered »
  (`10_conclusion.tex:44`) est la seule surface encore trop forte ; ch5 et le
  générateur RESULTS disent déjà « borne un grand effet, compatible avec un
  modeste, pas un test d'équivalence ». Aligné sur cette formulation.
- **#R6-08 (partial, corrigé)** « only the frontier tier » = **résidu de
  générateur** (`emit_paper_tables.py:1384,1464`) après le fix chapitres de
  `415b41f`, ET incohérence interne de ch5 (`342`/`362` « only the most capable »
  vs `365` « the capable tiers, most at the frontier »). **Deux** tiers de
  raisonnement baissent le structurel (K2.7-code 0.0736, K3 0.1778), pas un seul.
  Unifié partout en « the reasoning tiers, most at the frontier » (générateur ×2,
  ch5 ×2, ch6, ch10) ; RESULTS.md « frontier-tier weakness » reste compatible.
- **#R6-02 (partial, corrigé)** bornes 0.05%/0.24% : le périmètre « on this
  collection » est déjà à la source (ch4) et document-wide (how-to-read), mais
  absent des 3 surfaces résumé. Clause ajoutée à exec-summary, conclusion,
  problem.
- **#R6-03 (partial, corrigé)** l'exec-summary porte déjà le caveat 12/72 +
  longueur ; ajout de « une seule implémentation répliquée 12 fois » (le fait plus
  net que ch5 porte), pour que l'IC ne se lise pas comme 12 tirages indépendants.
- **#R6-12 (partial, corrigé léger)** ~~la règle mécanique `not X but Y` est
  **propre** (0 occurrence)~~ ; ~~2-3 ouvreurs `X is not Y` de ch5 allégés~~.
  **Ces deux affirmations sont fausses, corrigées le 2026-08-22 après
  vérification adversariale.** La règle mécanique compte **1** occurrence
  (`D_machinery.tex:148` « not pseudonymised but withheld »), tolérée par le
  contrat (§5.1, une fois par chapitre au plus), pas 0. Et **la passe ch5 n'a
  jamais eu lieu** : les seules lignes de `05_agency.tex` touchées par les trois
  commits du plan sont les 2 reformulations #R6-08 et une conversion `\Cref` en
  prose. Ce qui a bien été fait : la **dé-duplication de la redite
  exec-summary** (`92-101` disait « not an identification of the model » puis
  re-disait « what it identifies is the serving configuration »), vérifiable dans
  `git show 25ea3d8 -- paper/chapters/00_executive_summary.tex`.
  **Décision : la passe ch5 n'est pas reprise**, sur la clause du plan lui-même,
  **ne pas toucher les négations porteuses** (boîtes verdict, thèse). ch5 est le
  chapitre dont la thèse EST un négatif (aucune séparation établie sur
  l'agentivité), donc sa densité de négations est du fond et non un tic. Le
  dossier est corrigé plutôt que le chapitre.
- **#R6-13 (partial, corrigé léger)** méta-discours build/gate : déjà **cantonné
  à l'annexe D** (dont c'est le rôle, contrat §9) ; la prémisse « dans le corps »
  est fausse. Trim interne D seulement : anecdote « failed four times » (D:21-29)
  compressée, énumération du style-gate (D:181-209) resserrée. Aphorisme unique
  gardé.
- **#R6-14 (real_gap, corrigé)** légendes générées trop longues : `fig:statistical-power`
  (~260 mots, dont un paragraphe no-recruitment qui **duplique** ch9),
  `tab:pbq-verdicts` (~230 mots re-narrant la table). Coupées à
  constat + caveat porteur dans `emit_paper_plots.py` / `emit_paper_tables.py`.
  `fig:agency-null` **gardée** (son caveat de sélection est porteur).
- **#R6-15 (partial, corrigé)** biblio globalement uniforme ; seul vrai trou :
  `kaufman2012leakage` sans `pages` (TKDD 6(4), article 15). Ajouté. **Pas** de
  DOI rétro-ajoutés sélectivement (le split arXiv-par-eprint / journal-sans-DOI
  est cohérent et documenté dans l'en-tête du .bib).
- **#R6-10 (real_gap, corrigé)** aucun scénario PPV à prévalence réaliste
  (le SOC). Ajout d'**un** scénario « prévalence supposée » généré (jamais tapé) :
  PPV = p·TPR / (p·TPR + (1-p)·FPR) sur une grille de prévalences supposées, avec
  **deux gardes d'honnêteté obligatoires** : (1) chaque cellule dépend d'une
  prévalence **supposée**, pas mesurée ; (2) le FPR est mesuré contre le trafic
  **commun seul**, donc le PPV est une **borne haute optimiste** (la population FP
  réaliste, pentesters/red-teams/mimics, est quasi absente du corpus, cf ch4).

## Déjà traité (6, aucune action)

- **#R6-04** incertitude niveau-configuration : section dédiée `09_limits`
  « Sessions are not independent replicates » + portée au claim timing en ch5.
- **#R6-05** verdict « agency=met » : la table porte **deux** marqueurs
  (`\statusmet~met \statusopen~agency`) + légende explicite « must not be read off
  the met marker ». Le relecteur lisait une version mono-marqueur.
- **#R6-06** titre PBQ3 : déjà `\section{Behavioural clustering of serving
  configurations (PBQ3)}` ; « model attribution » ne survit que comme la question
  évaluée. La demande exacte du relecteur est déjà le titre.
- **#R6-07** PBQ2 = validation d'ingénierie : déjà le titre de section
  (« Autonomous triage: an engineering validation »), marqueur partial, boîte
  notmeasured.
- **#R6-09** « first study to » : absent ; le gap est déjà formulé « in our search
  we did not identify... structured but not systematic ».
- **#R6-11** boîte non-claims : `00_how_to_read` a déjà `\section*{What is not
  claimed}` (5 items). Une 2e boîte dupliquerait et dériverait.

## Rejeté (1)

- **#R6-19 (conflicts_constraint)** adoucir la couverture « PROVENANCE ≠ AGENCY »
  en « provenance is not agency » = adopter la **thèse bannie** par le contrat
  (`INSTRUCTIONS.md:200-202`, mécanisme sur une surface résumé). Le device
  couverture est **sanctionné** par le contrat §3 ; le sous-titre porte déjà la
  lecture mesurée non-mécaniste. Gardé. (Optionnel : resserrer le **commentaire
  source** `cover.tex:2` qui paraphrase la thèse même en commentaire.)

## Décision opérateur / expérience (3, tranchées par l'opérateur 2026-08-22)

- **#R6-16 (operator_decision) → SCINDER, choisi.** L'opérateur a tranché pour le
  **split en 2 documents** (papier principal + annexe technique), contre la
  recommandation « garder intégré ». **Exécuté dans un cycle dédié** (gros
  chantier LaTeX : contrat §1/§9 réécrit d'abord, 2e `main`, refs inter-documents,
  build à 2 cibles). Fait à part des 9 corrections ci-dessus pour la bissectabilité.
- **#R6-17 (operator_decision) → GARDER tel quel, choisi.** L'opérateur garde
  « Emre Altintac / AISecLab » sans ESIEE. Omission délibérée, aucune édition.
- **#R6-18 (new_experiment) → DIFFÉRER, choisi.** Pas de 2e harnais agent
  API-servi ce cycle. Les contrôles existants (null-planner mono + 7 familles,
  ladder S0/S1, open-vocab, leave-one-model-out) écartent déjà rigidité, modèle
  unique, longueur, split serving local/API ; la limite reste documentée
  honnêtement (`09_limits`). L'expérience reste l'unique levier « signal → preuve
  forte » si le budget s'ouvre plus tard.

## Vérification de bout en bout, 2026-08-22 (après coup)

Les 19 points repassés **à la source contre HEAD** (`dae57ad`) :
9 corrigés présents, 6 déjà traités toujours vrais, 3 décisions appliquées.
`#R6-19` : le résidu optionnel n'en était pas un, `cover.tex:2` porte la
reformulation sanctionnée et pas la thèse bannie, aucune édition.
`#R6-16` vérifié **par le build** (seule méthode possible, les labels
inter-documents vivent dans des macros générées) : les deux cibles compilent,
zéro référence indéfinie, zéro overfull box > 5 pt.

**Un résidu réel trouvé et clos : `#R6-14` avait été appliqué aux deux instances
nommées, pas à la classe.** Trois légendes étaient plus longues que celles qui
avaient été coupées. Une seule fautive, `fig:auc-comparison` (214 mots, énumérait
les lignes que ses propres étiquettes d'axe portent), coupée à 191 ; les autres
gardées parce que leur longueur est du caveat, sur le précédent `fig:agency-null`
posé par ce plan. Garde de classe `test_generated_captions_are_bounded`
(plafond 210 mots) + clause `INSTRUCTIONS.md` §7.
**La garde évidente a été réfutée avant d'être écrite** : le plus long run
verbatim partagé avec un chapitre plafonne au même 11 mots avant et après le
correctif, donc un contrôle de recouvrement aurait été vert sur son propre bug
(piège `RECH-PLAN-003#7`). Détail : [[Verification_RECH_PLAN_006_2026-08-22]].

## Passe adversariale sur la vérification elle-même, 2026-08-22 (`4e cycle`)

La vérification ci-dessus a été **re-vérifiée par 5 agents indépendants chargés
de la réfuter** (45 claims, 11 non-propres). Une auto-confirmation ne prouve
rien ; celle-ci a mordu. **Trois de mes affirmations étaient fausses ou
incomplètes**, et deux défauts que personne n'avait jamais nommés sont sortis.

- **#R6-10, une seule des deux gardes avait atteint le papier.** « FPR commodity
  seulement = borne optimiste » était bien dans `08_defense.tex` ; « la
  prévalence est **supposée**, pas mesurée » ne vivait que dans `RESULTS.md` et
  un commentaire Python. `grep -i "assum" 08_defense.tex` renvoyait **0**.
  Corrigé : les deux gardes sont maintenant nommées dans le chapitre.
- **#R6-12 faux sur deux points**, voir l'entrée corrigée plus haut.
- **`emit_paper_macros.py --check` était rouge par construction.** `tables` et
  `plots` retirent le tampon de build avant de comparer, `macros` comparait le
  fichier brut, donc son `--check` virait rouge **à chaque commit** et ne pouvait
  jamais signaler une dérive. **Aucun test ne l'appelait**, contrairement à
  plots. Aligné + gardé (`test_check_answers_drift_and_not_the_passage_of_time`).
- **Prose codée en dur, jamais signalée** : `emit_paper_tables.py` affirmait
  « the reasoning tiers, most at the frontier » au lieu de le lire du rapport.
  Exacte aujourd'hui, fausse dès que les tiers bougent : classe RECH-PLAN-005.
  Extrait en `_blurring_tiers()`, dérivé, 6 tests. Sortie **byte-identique**.
- **Le split avait laissé un document publié non gardé** :
  `test_no_hand_typed_decimals` ne scanne que `chapters/`. L'annexe A transcrit
  4 chiffres dérivés (42 / 240 / 198 / 17,5 %) sans rien qui les relie au
  scoreur. Exemption maintenant écrite au contrat §6 **et** épinglée.
- **La figure `fig:auc-comparison` avait perdu 4 AUC** qui n'étaient sur aucun
  label d'axe (ticks à 0,1 : 1 / 0,9995 / 0,9448 indistinguables). Remis **sur le
  graphique**, pas dans la légende, qui reste à 191 mots.
- **Faux positif à noter** : les vérificateurs ont vu « 6 tests échoués ». Ils
  passent en isolation (35 passed) ; c'étaient **mes 5 agents parallèles**
  martelant la même SQLite. Leçon : ne pas lancer la suite pendant un fan-out.

## Gardes tenus

- Chaîne anti-dérive : tout chiffre = macro générée ; les captions générées
  coupées re-vérifiées contre RESULTS.md (`TestPaperMacrosAgreeWithTheResultsBlock`).
- `provenance, not agency` reste bannie ; le device couverture n'est PAS cette
  thèse.
- Pas de recrutement humain, pas de re-run d'expériences closes ([[feedback_no_human_recruitment]]).

Voir [[project_paper_regen_reread_2026-08-22]] (cycle précédent, `415b41f`),
[[project_rech_plan_003_2026-08-21]] (arm open-vocab), le contrat `paper/INSTRUCTIONS.md`.
