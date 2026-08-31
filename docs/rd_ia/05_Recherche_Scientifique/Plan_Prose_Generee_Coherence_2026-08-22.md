---
type: plan
date: 2026-08-22
status: exécuté
id: RECH_PLAN_005
tags:
- papier
- reporting
- coherence
- generateurs
parent: Index_Recherche
---

# Plan d'action, cohérence de la prose générée (une prose codée en dur peut mentir quand ses données sont régénérées), 2026-08-22

> **EXÉCUTÉ le 2026-08-22.** #1 déjà clos (`4b8e16d`). #2 (docstring `_power_block`
> réalignée sur #12), #3 (paragraphe de puissance branché sur le drapeau
> `behaviour_space_separates` : plus jamais « separates: no » à côté de « power
> rises with n ») et #4 (garde `tests/test_generated_prose_direction.py`, 4 tests
> qui pilotent `_latency_block` et `_power_block` avec des rapports synthétiques)
> faits. Aucun chiffre mesuré ne bouge (seul le paragraphe de puissance se reflow,
> contenu équivalent).

Issu de la re-vérification de cohérence du papier ([[Amelioration_Papier_Panel_2026-08-21]],
puis passe adversariale). Citer les items comme `RECH-PLAN-005#N`.

## La classe de défaut, nommée

Un générateur (`emit_results_block.py`, `emit_paper_plots.py`) charge des données
depuis un artefact `data/*.json` et **affirme en dur une propriété de forme ou de
direction** de ces données (monotone, s'élargit, augmente, toujours, jamais, plus
haut). Quand l'artefact est **régénéré** et que la forme change, la prose codée en
dur devient fausse **sans qu'aucun test ne le voie**, parce que rien ne relie la
phrase qualitative à la valeur qu'elle décrit. C'est la **même famille** que le
`FN < 1%` / `FN = 0` codé en dur qui a été publié faux quatre fois : une prose qui
décrit un nombre au lieu de le lire.

Déclencheur concret : la correction du scoreur de latence (`0c7596a`) a changé
`separation_by_k` en `[10,22,25,29,36,43,40,40]` (culmine à k=30 puis redescend),
mais `RESULTS.md` disait toujours, en dur, que la marge « widens monotonically ».

## Items vérifiés (sweep des générateurs déjà fait avant ce plan)

**#1. Marge de latence « widens monotonically ». CORRIGÉ (`4b8e16d`).** Le
générateur lit désormais la trajectoire depuis `separation_by_k` et calcule le
libellé (« grows to a peak of 43, then narrows at 1 of the 7 steps, so it does not
widen throughout »), aligné sur la légende de la figure qui, elle, le calculait déjà.
Rien à faire, listé pour la trace.

**#2. Docstring périmée de `_power_block`.** `emit_results_block.py:562-565` dit
encore « the behaviour-only space **never reaches usable power** at any human sample
size... so the lever on PBQ1 is the feature set and not recruitment ». C'est
**l'ancien monde d'avant #12** : depuis, la behaviour space **sépare** et la
puissance **monte** (`required_n` 8-12). **Ne rend pas** dans `RESULTS.md` (c'est une
docstring), donc pas une incohérence publiée, **mais elle contredit le code courant**
et tromperait un mainteneur. Action : réécrire la docstring pour l'aligner sur #12
(la behaviour space sépare, la puissance monte, le recrutement n'est pas un levier
pour les claims publiés parce que PBQ1 tient par H1/H2, pas parce que la puissance
tomberait).

**#3. Couplage latent « Power there rises with n ».**
`emit_results_block.py:630` affirme en dur que la puissance **monte** avec n. C'est
**juste aujourd'hui** (agent au-dessus de l'humain, `behaviour_space_separates` = yes,
calculé via `_yesno`). Mais la phrase directionnelle est **découplée** du drapeau
calculé : si une future régénération reposait l'estimation sous l'humain, le bloc
dirait « Behaviour space separates: **no**. Power there rises with n » — auto-
contradiction, exactement #1 en latent. Action : conditionner la clause
direction (« rises/falls with n ») sur le drapeau `behaviour_space_separates` ou sur
la trajectoire réelle de la courbe de puissance, au lieu de l'affirmer en dur.

## Vérifié propre (aucune action)

- `emit_paper_plots.py:502` « the agent arm thins as k grows » : monotone **par
  construction** (une session ne compte pour k que si elle a fait ≥ k actions, donc
  le compte ne peut que décroître), et les deux bornes sont lues (`agent_counts[0]`,
  `[-1]`). Sûr.
- `emit_results_block.py:1716` « raw eta² rises with the level count » : **fait
  mathématique** sur eta², pas une propriété des données. Sûr.
- Les branches déjà calculées (`macro-F1 falls/rises {drop}`, le libellé de marge de
  la légende de figure) : calculées des deux côtés. Sûres.

## #4. Le garde (empêcher la régression)

Deux gardes ciblés, l'un factuel l'autre lint :

- **Cohérence inter-surface de la marge de latence** : un test qui régénère la phrase
  de marge de `RESULTS.md` et la clause `margin` de la légende `fig:detection-latency`
  et **assure qu'elles décrivent la même trajectoire** (elles lisent le même
  `separation_by_k`). Attrape la classe exacte où deux surfaces décrivent la même
  donnée et peuvent dériver.
- **Cohérence direction/drapeau de la puissance** : un test qui assure que « Power
  there rises with n » n'apparaît dans `RESULTS.md` **que si**
  `behaviour_space_separates` est vrai (et la clause opposée sinon).
- **Optionnel, lint** : signaler une liste noire d'adjectifs de forme (`monotonic`,
  `widens`, `always`, `never`, `strictly`) dans les **littéraux de chaîne émis** des
  générateurs, à trier à la main (beaucoup de faux positifs attendus, à garder
  permissif si retenu).

## Ordre d'exécution

1. **#2** (docstring, 0 risque, non publié) et **#3** (conditionner la clause, calcul
   trivial) ensemble : un cycle générateur, régénérer `RESULTS.md`, aucun chiffre
   mesuré ne bouge.
2. **#4** garde après, pour clouer la classe.

Aucun item ne demande de budget, d'étude live ni de rebuild sur l'hôte de données :
tout se régénère depuis les artefacts commités. `#1` est déjà clos.
