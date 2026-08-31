---
type: plan
date: 2026-08-23
status: exécuté
id: RECH_PLAN_007
tags:
- papier
- revue-externe
- finition
parent: Index_Recherche
---

> **EXÉCUTÉ INTÉGRALEMENT (2026-08-23).** Sur consigne « fais le plan d'action
> entier », les 4 items sont traités. #7-01 et #7-02 : commit `9961ae8`. #7-03 et
> #7-04 (que le relecteur ET moi avions laissés en jugement/optionnel) : exécutés
> avec discernement, ci-dessous. **Un balayage adversarial de TOUS les plans .md
> (RECH-PLAN-001..007), des journaux et du RAG (524 docs, 63 items recensés)
> confirme : ZÉRO item de correction offline ouvert restant.** Ne restent que des
> décisions de cadrage opérateur (#112/#114 : citer Botometer / énoncer le
> falsifieur, qui insèrent du contenu argumentatif dans un doc régi par contrat,
> NON auto-insérés), des expériences sous budget, et les limites délibérément
> gardées ouvertes.

# Plan d'action, 7e revue externe du livre blanc, 2026-08-23

> Revue IA tierce, transmise par l'opérateur. **Verdict : publiable comme white
> paper technique** ; peer-review « presque, mais pas tout à fait » (le seul vrai
> blocage restant = le canal timing, que le relecteur reconnaît comme une **limite
> connue d'une recherche correctement présentée**, pas un défaut). Le relecteur
> insiste : **on est en FINITION, pas en refonte** ; **ne pas fermer
> artificiellement les limites ouvertes**. Chaque point vérifié à la source (y
> compris le PDF rendu) avant d'entrer ici. Citer `RECH-PLAN-007#N`.

## Contexte

Le relecteur note une nette progression sur la version précédente : le split
main/appendix a résolu le problème éditorial principal ; le PPV/prévalence a
résolu une faiblesse opérationnelle ; le 3e harnais a renforcé le canal
structurel ; le bounded null a corrigé la faiblesse statistique. Ses notes de
qualité montent partout. Il ne reste que de la **finition**.

## Actions de finition (exécutables)

- **#7-01 (verdict cell, HIGH visuel, EXÉCUTÉ).** La cellule Status de PBQ1 se lit
  visuellement « ■ met □ agency » (vérifié page 8 du PDF), qu'un lecteur qui
  scanne peut mal parser en « PBQ1 : met/agency », contradictoire avec le fond.
  Les deux marqueurs sont un choix délibéré (RECH-PLAN-006 #R6-05 / revue V5) ;
  le correctif n'est pas de les retirer mais de **libeller chaque aspect** :
  « Detection ■ met / Agency □ open ». Colonne Status passée en `L{}` deux lignes,
  garde `test_paper_tables` mise à jour (l'intention V5 est préservée : deux
  marqueurs, l'agentivité ne se lit pas sur le marqueur met).

- **#7-02 (page presque vide, MEDIUM layout, EXÉCUTÉ).** Une ligne orpheline de
  l'annexe C déborde sur une page sinon vide (page 21 du PDF actuel ; le relecteur
  la voyait en « page 18 », sa pagination a bougé avec l'ajout du 3e harnais). D
  (nouveau chapitre) démarre de toute façon en page neuve, donc l'orpheline est du
  gâchis pur. Resserré la prose de C d'environ une ligne pour que la dernière
  phrase tienne sur la page précédente ; page vide supprimée (vérifié au build par
  le compte de pages et la détection PyMuPDF de page la plus vide).

## Jugement / optionnel (décision opérateur)

- **#7-03 (densité front-matter PBQ4, LOW, EXÉCUTÉ).** Cellule PBQ4 du tableau
  verdict resserrée dans `emit_paper_tables` : le résultat essentiel (l'évasion se
  scinde par canal : timing = artefact de serving évadé par self-hosting ;
  structure ne cède qu'aux tiers de raisonnement, à un coût en largeur de campagne)
  garde le sujet **dérivé** (`_blurring_tiers`) ; les chiffres (CoV 0.2175/0.7698,
  AUC 0.9556→0.7778, n 24/30) sont **retirés du front-matter et gardés au ch5/ch6**
  via les macros `\FigEvLadder*` (vérifié : les 4 valeurs vivent toujours dans les
  chapitres). Cellule 55 -> 46 mots. La légende renvoie déjà aux chapitres.

- **#7-04 (passe stylistique LÉGÈRE, LOW, EXÉCUTÉ).** Diagnostic à la source : les
  openers « What X » sont en fait **peu fréquents par chapitre** (1-2), ce qui
  confirme « passe légère, pas réécriture ». **3 variations** cassant la répétition
  « What X is » sur des phrases **non porteuses**, hors ch5 : `04_provenance:138`
  (« What the detector stores… » -> « The record the detector keeps… »),
  `04_provenance:176` (« What it refutes is… » -> « It refutes… », réduit un triple
  « what »), `10_conclusion:93` (« What the remaining collections add is… » -> « The
  remaining collections add… »). **NON touché** : les « X is real but not Y »
  (résumé exécutif L85, ch1 L150) = **substance** (la thèse « signal réel mais
  interprétation ouverte » que le relecteur a saluée), et la phrase-thèse
  timing/agency de `10_conclusion:22`. Gardes de style toutes vertes.

## Limites ouvertes = GARDÉES (pas des trous, ne pas fermer)

Le relecteur est explicite (ses points 9 et 22-23) : ces limites rendent le papier
défendable et **ne doivent pas être fermées artificiellement dans le texte**.

- **Canal timing.** Le classifieur timing repose sur l'unique harnais honeypot ;
  les 12 négatifs viennent d'une seule implémentation ; le 3e harnais ne teste pas
  le timing sur le même honeypot (cible stub). C'est le seul vrai point qu'un
  reviewer sérieux attaquerait, **mais le document le dit lui-même** ; le
  relecteur le classe « limite connue d'une recherche correctement présentée »,
  acceptable en white paper. Le fermer = 2e harnais honeypot-servi ou resampling
  clusterisé par script = **grade peer-review, expérience/budget**, hors périmètre
  du white paper.
- **Tier humain n=2** : data gap documenté, pas maquillé. Recrutement humain
  **jamais un levier** ([[feedback_no_human_recruitment]]).
- **Third-party agent non évalué** ; comportement humain = data gap. Gardés
  ouverts.

## Gardes tenus

- Finition seulement, aucune donnée re-calculée, aucun chiffre mesuré déplacé.
- Chaîne anti-dérive intacte ; ne pas fermer les limites ouvertes.
- Vérifier les correctifs de layout **par le PDF rendu** (page count + page la plus
  vide via PyMuPDF), pas seulement par le source.

Voir [[Harnais_API_Servi_R6-18_2026-08-23]] (le 3e harnais que cette revue salue),
[[project_revue_externe_6_split_2026-08-22]] (le split main/appendix qu'elle salue).
