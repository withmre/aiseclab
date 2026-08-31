---
type: plan
date: 2026-08-24
status: exécuté
id: RECH_PLAN_010
tags:
- papier
- revue-externe
- redaction
- positionnement
parent: Index_Recherche
---

> **EXÉCUTÉ 2026-08-24.** 10e revue externe : le papier est publiable, et le
> relecteur demande maintenant un **repositionnement rhétorique**, pas une
> refonte scientifique. Consigne opérateur, qui est la règle de tout l'exercice :
> **exagérer l'IMPORTANCE d'un résultat, jamais son CONTENU.** Zéro surclaim,
> zéro incohérence.
>
> Une vérification préalable de 5 lentilles sur la trentaine de chiffres cités
> par le relecteur a trouvé **presque tout exact** mais **trois pièges** qui
> auraient transformé le repositionnement en surclaim, et **trois contradictions
> internes** qui le bloquaient. Corrigés d'abord, repositionnement ensuite.

# Plan de repositionnement affirmé, 2026-08-24

## §A. La stratégie, en une règle

Le relecteur a raison sur le fond : le matériau porte une thèse forte et le
document la sous-vend. Il distingue trois niveaux, et seul le troisième est
interdit :

1. **Factuel.** « The deployed score reaches an AUC of 1 against commodity
   traffic. » Incontestable.
2. **Interprétation forte mais défendable.** « One detector, two comparisons, a
   saturated area and a null. » Toujours défendable.
3. **Surclaim.** « LLM agents are inherently detectable. » Interdit, non parce
   que c'est agressif, mais parce que le résultat ne le démontre pas.

Le repositionnement vit entièrement au niveau 2.

## §B. CE QUI NE POUVAIT PAS ÊTRE FAIT TEL QUE PROPOSÉ

Trois propositions du relecteur sont des surclaims. Les refuser est ce qui rend
le reste solide, pas ce qui l'affaiblit.

**B1. « The detector detects provenance, not agency. »** C'est **la formulation
que le contrat bannit nommément**. `INSTRUCTIONS.md:27-34` :

> « The score separates provenance, not agency » [...] asserts a mechanism the
> controls do not identify: the commodity separation is carried by provenance
> and that part is measured, but reading the matched-channel null as « the score
> measures provenance » goes further than the evidence. Chapters may state the
> inference; no summary surface may state it as a result. **This is the fourth
> time the same over-claim had to be walked back.**

Ce qui EST autorisé (`INSTRUCTIONS.md:198-200`) est le **contraste entre deux
comparaisons mesurées** : le score sépare l'agent du trafic commodity et ne le
sépare pas d'un jumeau scripté. C'est cette forme, et elle seule, qui a été
employée partout. Elle est aussi frappante et elle est vraie.

**B2. « The record format itself leaks the class », appuyé sur l'AUC 0.9448.**
Piège de sens, et le plus dangereux du lot. Le 0.9448 n'est pas mesuré contre le
trafic commodity ni contre le jumeau scripté : il l'est sur le corpus de
calibration, **1712 enregistrements agent contre 22 négatifs, dont 20 graines
synthétiques et 2 sessions humaines réelles**. L'artefact porte lui-même la
note « Negative class is synthetic: AUC is not publishable », et le chapitre 7
donne le mécanisme : les graines ont été **fabriquées** pour ne porter qu'un
sous-ensemble étroit des champs comportementaux. Titrer que le format de
l'enregistrement trahit la classe généraliserait une propriété de 20 graines
construites à la main en une affirmation sur le trafic réel.
**Ce qui est défendable et reste fort** : sur ce corpus, un classifieur qui ne
lit que la présence des clés atteint 0.9448 contre 0.9995 pour le composite,
donc le composite n'achète que 0.05 au-dessus de la simple forme de
l'enregistrement. C'est précisément pourquoi chaque aire est publiée contre sa
propre baseline de missingness et non contre 0.5. La conséquence
méthodologique est le titre ; la propriété du trafic réel ne l'est pas.

**B3. « Six of nine features separate » présenté comme six signaux.** Le compte
est littéralement exact, mais **seuls cinq sont indépendants** : `burstiness` et
`coefficient_of_variation` sont **une seule quantité écrite deux fois**
(B = (CoV-1)/(CoV+1), Spearman 1.0, AUC identiques à quatre décimales,
0.7358 / 0.7358). L'annexe E le divulgue. « six of nine features » reste
disponible ; « six independent signals » est interdit.

## §C. TROIS CONTRADICTIONS INTERNES, corrigées AVANT le repositionnement

Toutes portent sur le second harnais, et toutes datent du bras honeypot du
2026-08-23 qui n'a pas été propagé.

- **Chapitre 5 se contredisait à 40 lignes d'intervalle.** La légende de
  `tab:control-ladder` disait « the second harness recorded only the structural
  set » et la ligne imprimait `n/d` en timing, alors que le même chapitre
  rapporte plus bas une aire timing de 0.9367 sur ce bras. **Une ligne
  « Second harness, live target » a été ajoutée**, et la légende énonce le
  renversement de direction (agent CoV 0.3456 contre script 0.7592), donc l'aire
  ne corrobore rien : elle sépare dans l'autre sens.
- **Chapitre 9, deux phrases devenues fausses** : « the second harness could not
  exercise the timing channel ». Il l'a fait. **L'argument survit, la phrase
  non** : ce qui lèverait la limite est un second agent dont le chemin de
  serving produit un timing dispersé, et cet agent-là est métronomique. Réécrit
  en « ce qui existe hors du harnais primaire contredit la direction plutôt que
  de la corroborer », plus vrai et plus fort.
- **Chapitre 10, troisième instance** de la même péremption, corrigée de même.

## §D. UNE PROSE GÉNÉRÉE FAUSSE (classe RECH-PLAN-005)

`RESULTS.md` affirmait « neither the agent nor the target-matched script cleared
the estimator floor » pour les trois bras du second harnais. **Faux pour un des
trois** : le bras GPT-4o-mini avait un canal timing (AUC 0.9883). La phrase
généralisait la ligne agrégée à tous les bras. Remplacée par `_stub_timing_clause()`
qui **lit** `timing_available` par bras. **Le papier n'était pas touché** :
ni 0.9883 ni la phrase fautive n'apparaissent dans le PDF construit.

## §E. CE QUI A ÉTÉ FAIT

- **Résumé exécutif** : le hedge était dans la PREMIÈRE phrase (« and easy to
  misread »), avant que le résultat n'atterrisse. Réécrit en Résultat -> Preuve
  -> Renversement : l'aire saturée et la bande vide d'abord, puis « Then the
  control arrives », puis « One detector, two comparisons, a saturated area and
  a null ». Aucun chiffre ajouté, aucun retiré.
- **Conclusion** : atterrissage ajouté. « What generalises from this corpus is
  not the detector. It is the order in which the measurements were taken [...]
  A strong score is not evidence of agency. A strong control is. »
- **Limites rendues offensives, sans rupture de voix.** Le papier est écrit à la
  voix impersonnelle (un seul « we » dans tous les chapitres), donc le
  « WE REFUSE TO CALL N=2 A HUMAN BASELINE » du relecteur aurait cassé le ton.
  Rendu par des déclaratives fermes : « \FigPowerHumanFPsamples{} instrumented
  sessions are not a human baseline, and nothing here is reported as one » et
  « Field generalisation was not tested [...] That is a stated boundary of the
  collection, not an assumption left implicit. »
- **README** : « 115 pages » était périmé (84 + 38). Blurb réécrit au même
  rythme, et l'échelle numérotée en six points du relecteur ajoutée **à
  l'intérieur des marqueurs `results:`**, donc chaque décimale est vérifiée
  contre `RESULTS.md` par `test_published_figures`.

## §F. CE QUI A ÉTÉ REFUSÉ, ET POURQUOI

- **Une page « Key findings » séparée.** Elle existe déjà, éclatée : la figure
  à trois lignes du résumé exécutif, `\TabDetectorSees` (quatre comparaisons),
  `\TabPBQVerdicts` (quatre questions) et `tab:control-ladder` (neuf bras de
  contrôle). Une sixième surface de synthèse serait la redite que le contrat
  bannit et que la revue de première édition avait rejetée. **Ce qui manquait
  était le ton, pas une table de plus.** L'échelle numérotée est partie au
  README, où elle n'a aucun coût.
- **Placer une page en `paper/frontmatter/`.** Piège mécanique trouvé par
  l'audit : `_chapter_files()` et `_prose_files()` ne couvrent **pas**
  `frontmatter/`, donc une page écrite là échapperait à l'interdiction des
  décimales tapées à la main, aux listes de phrases bannies et au méta-discours.
  Toute page nouvelle va dans `paper/chapters/`.
- **Compresser l'annexe D à 1-2 pages.** Mesuré : D fait 8 pages dont environ 5
  de machinerie de build, mais 2 de ces pages sont des bitmaps de console. Le
  plancher réel est 3 pages, pas 2, et la coupe repagine un document que 10
  revues ont validé. **Différé, mesure enregistrée.**
- **Les 4 PBQ, le terme « PBQ », la limite AUC 0.8608.** Le relecteur dit
  lui-même que ce ne sont pas des corrections nécessaires.

## §G. Dernière passe de précision lexicale (11e revue, même jour)

Verdict du relecteur après le repositionnement : **publiable, plus aucun blocage
méthodologique ou éditorial**, main paper ~92 % prêt, annexe ~95 %. Cinq
formulations trop absolues restaient, toutes vérifiées à la source avant d'être
touchées (les cinq étaient exactes, ce relecteur cite juste) :

| Avant | Après | Pourquoi |
|---|---|---|
| `does not repeat itself` | `does not have to repeat itself` | Un agent LLM **peut** répéter une action ; la phrase suivante disait déjà le vrai point (trajectoire décidée pendant l'attaque). Le contraste avec « a fixed program repeats itself » survit. |
| `Three findings survived their controls` | `Three findings remain after the main controls, and they do not carry equal interpretive weight` | « survived » suggérait trois conclusions **causales** établies, alors que l'une des trois est « timing réel, mécanisme non identifié ». |
| `The method transfers.` | `The evaluation discipline transfers.` | Protège contre une citation du type « les résultats sont transférables ». Ce qui est portable est la discipline de contrôle, et le paragraphe l'énumère déjà. |
| `fast and error-free on its fixture` | `fast and makes no recorded error on its fixture` | Presque aussi fort, techniquement plus propre : 31 TP, 19 décisions LLM, préfiltre qui reconnaît son propre générateur. |
| `Hurst exponent` (corps) | `Hurst-derived feature` | Évite qu'un lecteur infère une propriété de mémoire longue. **L'annexe garde `The Hurst exponent, as implemented`**, qui est l'endroit où le terme se définit. |

Le 5e a demandé une passe dans le **générateur** `emit_paper_plots.py` : la
dernière occurrence nue vivait dans une légende générée. Corps du papier
désormais à **0** occurrence nue, annexe inchangée à 8.

**Explicitement NON touché**, sur consigne du relecteur : la chute de la
conclusion (« A strong score is not evidence of agency. A strong control is. »),
l'ouverture « Then the control arrives », et les trois niveaux de preuve du
« How to read ». À ce stade le risque s'inverse : trop réécrire retirerait la
personnalité qui fait l'intérêt du document.

## Gardes tenues

- Chaque chiffre du relecteur vérifié à la source avant usage.
- Aucune limite ouverte fermée : le timing reste non établi comme agentivité, et
  le n=2 humain reste un trou de données déclaré.
- Aucune décimale tapée à la main : tout passe par macro générée, et le bloc
  README est sous marqueurs vérifiés.

Voir [[project_qa_publication_premiere_edition_2026-08-24]] (cycle précédent),
[[Plan_Revue_Externe_9_2026-08-24]].
