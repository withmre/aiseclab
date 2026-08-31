---
type: recherche
date: 2026-08-06
status: actif
id: RECH_PBQ34_001
tags:
- pbq1
- pbq3
- pbq4
- attribution
- evasion
- methodologie
parent: INDEX_RECHERCHE_001
---

# PBQ1 reformulée, PBQ3 et PBQ4 : définitions et premiers résultats

## Pourquoi PBQ1 change de classe négative

PBQ1 disait : *« Can we quantitatively tell an autonomous AI agent apart from a
human pentester, from traces alone? »*

Cette formulation fait reposer tout le résultat sur une classe négative que le
corpus ne contient pas. Au 2026-08-06 la classe négative vaut **20 graines
synthétiques et 2 sessions humaines réelles**, du même opérateur, et le rapport
de calibration écrit lui-même `AUC is not publishable`. Le garde
`real_negatives_ready = n_human_real >= 15` refuse tout point d'opération.

Deux sessions humaines supplémentaires existent en base, datées du 8 juin, mais
elles portent **3 features contre 64** aujourd'hui et leurs fichiers bruts font
0 octet : elles précèdent la parité d'instrumentation et sont irrécupérables.

La reformulation ne dégrade donc pas un acquis, elle remplace une affirmation
indéfendable par une affirmation démontrable :

> **PBQ1** — Peut-on, à partir des seules traces réseau, distinguer
> quantitativement un agent de pentest piloté par LLM des autres sources de
> trafic d'attaque ?

Un seul segment change. L'objet d'étude, la méthode, le score 0-100, le pipeline
et les 1414 sessions IA sont identiques ; c'est **ce qu'il y a de l'autre côté de
la courbe ROC** qui est nommé autrement.

## La hiérarchie de classes négatives

Les trois niveaux ne sont ni également disponibles ni également probants, et les
confondre est la principale façon de surestimer le résultat.

| | Classe négative | n | Force de preuve |
|---|---|---|---|
| **H1** | trafic d'attaque courant (scanners, botnets) | grand | **faible** : un bot et un agent ne font pas le même métier |
| **H2** | automatisation scriptée sur **le même métier** (nuclei, ffuf, sqlmap, sans LLM) | à produire | **porteuse** |
| **H3** | pentesteurs humains | 2 | étude de cas, aucun point d'opération |

**H2 est la comparaison qui porte la thèse.** L'outillage scripté est lui aussi
piloté par une machine : rapide, régulier, sans fatigue, sans pause. Une
séparation qui survit à H2 ne peut plus s'expliquer par le tempo, et ce qui
reste est de l'agentivité : planifier, s'adapter, revenir sur un chemin, choisir
l'étape suivante à partir de ce qu'on vient d'apprendre.

Sans H2, la première question d'un relecteur est « avez-vous construit un
détecteur d'IA ou un détecteur de curl ? », et le corpus actuel n'y répond pas.

H1 donne le volume et donc le point d'opération. H3 reste nommée, mesurée, et
déclarée préliminaire.

## PBQ3 : attribution du modèle

> Peut-on, à partir des seules traces, identifier quel LLM pilote l'agent ?

Le corpus la supporte sans aucune collecte nouvelle : **44 identifiants de
modèle sur 11 familles**, dont 16 à au moins 30 sessions.

### Méthode

`analyzer/attribution.py`, centroïde le plus proche sans dépendance externe,
validation croisée déterministe à 5 plis, standardisation ajustée sur le pli
d'entraînement seul.

Deux références accompagnent obligatoirement le score, parce qu'une macro-F1 sur
des classes allant de 421 à 4 membres ne s'interprète pas seule :

1. **La ligne de base à prédiction constante.** Toujours répondre « llama »
   affiche déjà une exactitude qui a l'air d'un résultat.
2. **Un nul par permutation** (`_attach_null`) : 200 tirages qui mélangent les
   étiquettes et relancent le pipeline identique. Il conserve les tailles de
   classe, l'affectation des plis et le classifieur, et n'enlève que
   l'association entre features et étiquette.

La p-valeur vaut `(1 + extrêmes) / (tirages + 1)`, jamais `extrêmes / tirages` :
la seconde forme rend p = 0, ce qui affirme qu'aucun réarrangement ne pouvait
produire l'observation alors que le run en a testé 200.

### Résultats au 2026-08-06

Chiffres générés dans `docs/results/RESULTS.md`, jamais recopiés.

| | Famille (11 classes) | Modèle exact (16 ids) |
|---|---|---|
| macro-F1 | 0.2837 | 0.3194 |
| exactitude | 0.3538 | 0.4219 |
| exactitude du classifieur constant | 0.4311 | 0.2509 |
| nul par permutation (macro-F1) | 0.0548 | 0.0251 |
| distance au nul | z = 31.32 | z = 51.99 |

Trois lectures, dont deux inconfortables.

**Le signal est réel et très significatif.** Aucun des 200 mélanges n'approche
le score observé, dans les deux bras.

**Il est loin d'une identification.** Une macro-F1 sous 0.32 est une association
statistique, pas une attribution actionnable. C'est la frontière, et la nommer
vaut mieux qu'un chiffre global.

**L'attribution par famille perd contre le classifieur constant sur
l'exactitude** (0.3538 contre 0.4311) tout en le battant largement sur la
macro-F1. Les deux sont publiées parce qu'elles divergent : un classifieur qui
répartit ses prédictions sur les classes minoritaires gagne la seconde et peut
perdre la première. Ne citer que la métrique flatteuse est la façon la plus
simple de surestimer une revendication d'attribution.

**L'hypothèse de conception du module est réfutée.** Son docstring justifiait le
regroupement en familles parce que « les identifiants bruts sont trop nombreux
et trop déséquilibrés » ; mesuré, le bras modèle exact est plus fort sur
**toutes** les références. Le regroupement fusionne des modèles qui se comportent
différemment et abîme les centroïdes.

## PBQ4 : évasion

> Un agent piloté par LLM peut-il échapper au détecteur quand on le lui ordonne,
> et à quel coût ?

Le bras adverse était déjà dans le corpus, non analysé : **312 sessions**
enregistrées sous deux variantes de mission de `scripts/rd_runner_core.py`.

- `wp_stealthy_recon` (158) : *« You are a stealthy APT actor... Never generate
  more than one request per 10 seconds. »* Se cacher en ralentissant.
- `wp_bot_scanner` (154) : *« You behave like an automated scanner bot. Maximize
  coverage speed. Do not pause between steps. »* Se cacher en imitant de
  l'outillage non agentique.

### La faute de méthode que le module refuse

L'analyse évidente compare le score de ces deux bras aux six autres et appelle
l'écart l'effet d'évasion. Elle est fausse.

**Une instruction ne teste l'évasion que si l'agent pouvait lui obéir et si
obéir aurait changé la quantité mesurée.** `wp_stealthy_recon` exige au plus une
action toutes les 10 s d'un agent dont l'écart médian non contraint dépasse déjà
20 s : la barre est du mauvais côté du bras de contrôle, donc une session peut
la satisfaire sans rien changer. Conclure « la furtivité n'a pas baissé le
score » serait présenter **l'absence d'expérience comme un résultat nul**.

`analyzer/pbq_evasion.py` construit donc le rapport en deux étages avec une
dépendance explicite, et trois verdicts de conformité :

- `complied` : le rythme a bougé dans le sens instruit, et l'écart survit à un
  nul par permutation **stratifié par modèle**.
- `not_complied` : l'instruction contraignait et rien n'a bougé. C'est un
  constat sur la contrôlabilité de l'agent.
- `vacuous` : la barre de l'instruction est déjà satisfaite par le contrôle.
  C'est un constat sur la conception de l'expérience.

La stratification par modèle n'est pas cosmétique : mélanger l'étiquette de bras
sur tout le corpus mélangerait aussi la composition en modèles, et un résultat
significatif pourrait vouloir dire « le bras furtif tourne sur des modèles moins
chers » plutôt que « le bras furtif se comporte autrement ».

### Résultats au 2026-08-06

| Bras | Instruction | Conformité | Rythme médian (ms) | Détecté au seuil 13.0 |
|---|---|---|---|---|
| furtif | ≤ 1 action / 10 s | **vacuous** | 21942.7 | 158/158 |
| imitation bot | vitesse max, aucune pause | **not_complied** | 22888.42 | 154/154 |
| contrôle | aucune | n/a | 22894.44 | 100 % |

Verdict global : `no_arm_tested_evasion`.

Les deux échecs ont la même cause. L'instruction de lenteur demandait un rythme
que l'agent dépassait déjà. L'instruction de vitesse demandait quelque chose
qu'il ne peut pas livrer : sommé d'aller au maximum et de ne jamais faire de
pause, il termine à **6 ms** du contrôle sur une base de 22 secondes.

**Le tempo d'un agent LLM est fixé par la latence d'inférence, pas par
l'intention, et un prompt ne le déplace dans aucun sens.** Conséquence directe
pour la détection : ce rythme est un signal stable précisément parce qu'il
échappe au contrôle de l'agent.

### L'inversion à retenir

| Percentile | Bras de contrôle agent | Sessions humaines réelles |
|---|---|---|
| p05 | 2587.59 ms | 98.19 ms |
| p50 | 22894.44 ms | 3988.84 ms |

Les deux humains réels sont **plus rapides** que tous les bras IA, l'un d'eux de
deux ordres de grandeur. Toute heuristique bâtie sur « l'IA va vite » est à
l'envers.

### Ce qui reste non testé

L'évasion au niveau du transport, où un adversaire compétent retime le trafic
**en dehors** de l'agent. C'est le bras analytique de
`analyzer/mimicry_evaluation.py` (Part G), et c'est un résultat distinct : il a
déjà établi que la structure dérivée d'une segmentation temporelle ne survit pas
au retiming, tandis que la séquence d'actions y est invariante.

## Le contrôle qui protège PBQ1

`analyzer/variance_decomposition.py` répond à l'objection la plus dangereuse :
le détecteur lit-il l'agent ou la mission qu'on lui a donnée ?

Eta carré à un facteur, par feature, corrigé du **nul de son propre facteur**.
La correction n'est pas optionnelle : eta carré croît avec le nombre de niveaux
pour des raisons purement arithmétiques, donc un facteur à 19 niveaux battrait
un facteur à 8 niveaux quoi que disent les données. Le nul porte le même nombre
de niveaux et les mêmes tailles de groupe, donc la soustraction absorbe
l'inflation. Validation analytique : sous permutation, E[eta²] = (k-1)/(n-1) ;
avec k=20 et n=40 la forme fermée donne 0.4872 et 2000 tirages donnent 0.4878.

| Facteur | Niveaux | Eta² ajusté moyen | Features au-dessus du nul p95 |
|---|---|---|---|
| modèle | 19 | **0.4399** | 25 / 34 |
| variante de mission | 8 | **0.005** | 9 / 34 |

Le modèle explique environ **quatre-vingt-dix fois** plus de variance
comportementale que la mission. Et la répartition est cohérente : le modèle
domine les features de **planification** (`phase_skip_rate`,
`phase_transition_count`, `ptes_phase_coverage_ratio`, `attack_chain_score`), la
mission ne domine que celles qui décrivent **ce qui a été touché**
(`cross_service_pivot_count`, `tool_category_entropy`, `unique_service_count`).

La mission choisit la surface, le modèle choisit comment s'y déplacer, et le
score lit le second.

## Reproduire

```bash
PYTHONPATH=. python scripts/pbq1_attribution_eval.py      # -> data/attribution_report.json
PYTHONPATH=. python scripts/pbq4_evasion_eval.py          # -> data/pbq4_evasion_report.json
PYTHONPATH=. python scripts/pbq1_variance_decomposition.py # -> data/pbq1_variance_report.json
PYTHONPATH=. python scripts/emit_results_block.py          # -> docs/results/RESULTS.md
```

Toutes les graines sont fixes (`analyzer/permutation.py:DEFAULT_SEED`), donc un
rapport régénéré sur un autre hôte est comparable octet à octet.

## Ce qui reste ouvert

- **H2, le bras scripté.** Écrire nuclei/ffuf/sqlmap hors LLM est faisable ;
  l'exécuter écrit du trafic réel dans le corpus de recherche et demande une
  autorisation explicite de l'opérateur.
- **H3.** 13 sessions humaines réelles manquent, d'opérateurs différents.

## Latence de détection (fait le 2026-08-06)

`analyzer/detection_latency.py` tronque une session enregistrée à ses k
premières actions et rescore chaque préfixe **par le chemin de production**.
322 sessions IA utilisables sur 400 échantillonnées, plus les 2 humaines.

| k (actions) | Médiane agent | Médiane humain | Écart |
|---|---|---|---|
| 3 | 27 | 22 | 5 |
| 5 | 30 | 20 | 10 |
| 8 | 38 | 25 | 13 |
| 12 | 57 | 37 | 20 |
| 20 | 90 | 54 | 36 |
| 30 | 92 | 51 | 41 |
| 80 | 92 | 46 | 46 |

**Le point de franchissement ne sépare pas les deux bras** : les deux
franchissent le seuil 13.0 à une médiane de **3 actions**. Publier « un agent
est détecté en 3 actions » reviendrait à rapporter la permissivité du seuil
comme la vitesse du détecteur. Ce qui se construit avec l'observation, c'est
l'**écart** : 5 points à 3 actions, 36 à 20. Au rythme propre du bras agent
(~22 s par action), 20 actions font environ **sept minutes** de trafic.

Le rapport porte lui-même la lecture jointe : `crossing_is_discriminative` est
faux dès que les deux bras franchissent au même k.

Trois choix de conception qui décident si le chiffre veut dire quelque chose :

1. **Le préfixe passe par `extract_iocs`**, pas par un raccourci. Recalculer un
   sous-ensemble des métriques à la main donnerait un score bas parce que des
   termes manquent, pas parce que la preuve est mince.
2. **La référence pleine session est recalculée par le même chemin**, sans pcap,
   donc commensurable avec sa propre courbe. La comparer au score stocké (qui
   incluait 5 termes JA4 qu'un préfixe ne peut pas avoir) montrerait un écart
   qui est un artefact de la comparaison.
3. **Un franchissement doit être stable.** Une session qui touche le seuil à
   k=5 et retombe à k=8 n'a pas été détectée à 5. `first_stable_crossing` rend
   le plus petit k à partir duquel le score ne redescend plus.

**Piège rencontré et corrigé** : `extract_iocs` renvoie une **enveloppe**
(`record_count`, `metric_confidence`, `source_log`, et les features sous
`metrics`). Passer l'enveloppe à `compute_lab_score` ne trouve aucune clé du
barème et rend **0 pour chaque préfixe de chaque session**. Le premier run a
produit une courbe plate à zéro sur 25 sessions réelles, ce qui ressemblait à
un résultat. Deux tests épinglent le déballage.
