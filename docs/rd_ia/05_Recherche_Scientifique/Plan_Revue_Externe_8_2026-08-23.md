---
type: plan
date: 2026-08-23
status: triage
id: RECH_PLAN_008
tags:
- papier
- revue-externe
- finition
- experience-budget
parent: Index_Recherche
---

> **Plan de triage, PAS encore exécuté.** Chaque point de la 8e revue a été
> vérifié à la source contre le paper à HEAD `37755db` par un audit
> multi-agents (8 clusters, 30 points, 0 erreur, chaque verdict ancré sur une
> citation verbatim du fichier réel). **Résultat central du triage : 15 des 30
> points sont DÉJÀ FAITS dans le paper** (le relecteur a lu le PDF et
> redécouvert ce qui y est). Le travail réellement ouvert est petit : 4
> correctifs éditoriaux (prose, zéro chiffre), 2 « à remonter en tête »
> optionnels, 5 décisions opérateur, 1 limite gardée ouverte, et 3 options
> d'expérience (dont la meilleure est GRATUITE). Ne pas re-dériver la colonne
> « déjà fait ».

# Plan d'action, 8e revue externe du livre blanc, 2026-08-23

> Revue IA tierce, transmise par l'opérateur. **Verdict du relecteur :
> publiable en l'état comme white paper technique / preprint après une dernière
> passe éditoriale ; PAS encore prêt pour un peer-review sévère**, à cause d'un
> seul point structurel : le bras timing négatif ne contient qu'**une seule
> implémentation scriptée survivante** (12 sessions), donc le bootstrap au
> niveau session sous-estime l'incertitude au niveau configuration. Le
> relecteur insiste (comme la 7e revue) : **ne pas fermer artificiellement la
> limite timing = agentivité** ; la déclasser, pas la supprimer. Grades :
> intérêt 9, question 9, archi 8, rigueur 7.5, stats 7, transparence 9,
> repro 8.5, cohérence 8.5, rédac 8, design 8.5.

## Le vrai message de la revue

Le relecteur salue exactement ce que le paper a construit sur 7 cycles :
**provenance ≠ agency**, le démontage de sa propre hypothèse initiale
(AUC 1.00 → 0.522 → 0.8608, mécanisme non identifié), la transparence sur les
nulls, le missingness baseline, la traçabilité de l'annexe. Ses 6 « correctifs
prioritaires » (§18) portent sur la **présentation**, pas sur le fond, et la
vérification montre que **presque tous sont déjà en place**. Ce plan sépare ce
qui reste réellement de ce qui a été redécouvert.

---

## §A. DÉJÀ FAIT (15) — vérifié à la source, NE PAS re-exécuter

| # | Demande du relecteur | État vérifié |
|---|---|---|
| R16 | « PBQ1 met » doit se lire Detection/Agency | **FAIT** (#7-01). `tables.tex:48` : `Detection \statusmet~met\newline Agency \statusopen~open`, légende deux-parties. Généré par `emit_paper_tables.py:1413`. |
| R-timing-a | Déclasser AUC 0.8608, « 12 sessions / une implémentation » **adjacent** au chiffre et **dans le résumé exécutif** | **FAIT.** Le caveat « 12 of 72 / one tool chain / single implementation replicated » est adjacent au chiffre dans `00_executive_summary.tex:74-79`, `05_agency.tex:108-113`, ET la légende de figure `plots.tex:231`. Seul le mot littéral « exploratory » est absent (ajout d'un mot, optionnel, cf §B). |
| R-timing-b | Phrase « unité expérimentale » visible **près du résultat** | **FAIT.** `05_agency.tex:111-116` juste après le result box : « a resampling clustered by script would be wider, and how much wider this corpus cannot say, because it holds exactly one surviving script » ; section dédiée `09_limits.tex:106-119` ; écho `RESULTS.md:296`. |
| R3 (×5) | Hurst = statistique « Hurst-like », pas exposant validé ; garde anti-artefact ; cas dégénéré divulgué | **FAIT** dans l'annexe E : « not a long-memory exponent and no claim in this document treats it as one » ; cas `m=9` deux échelles → un préfixe divulgué ; garde = null-planner (retire longueur + config estimateur + serving ensemble, séparation survit) ; nom de champ `hurst_exponent` préservé. |
| R5 | Section attribution → « clustering de config de serving » | **FAIT.** `06_other_questions.tex:91` titre : `Behavioural clustering of serving configurations (PBQ3)` ; result box : « What is attributed is the serving configuration, not the model ». |
| R18.3 | Distinguer model / provider / serving / endpoint | **FAIT** et cohérent partout (exec summary, positioning, PBQ3, defense signal-matrix, limits variance-decomp, table verdict, README body). |
| R04 | Triage PBQ2 = résultat d'ingénierie, pas science headline | **FAIT.** `06_other_questions.tex:14` titre : `Autonomous triage: an engineering validation (PBQ2)` ; verdict `\statuspartial` ; kappa 1.0 divulgué « single annotator, who also authored the labels ». |
| R13 | Réserver « reproducible » strictement | **FAIT.** Annexe C lie « reproducible » au seul tier bare-clone ; les chapitres n'utilisent jamais « reproducible/fully reproducible » (seulement le verbe « reproduce » au sens réplication). |
| R14 | Bibliographie petite | **FAIT / assumé.** 17 entrées, politique divulguée (primaires vérifiées seulement), `02_positioning:181-187` donne bases + familles de requêtes + « structured but not systematic ». |
| R9-meta-chapters | −10-15 % de méta-discours dans les chapitres | **FAIT.** `test_no_meta_discourse` gate la liste §5.1 ; un grep des chapitres ne trouve aucune cible. |
| R9-notXbutY | Moins de « not X but Y » (hors thèse) | **FAIT.** Le contrat limite le cadre à 1×/chapitre, exempte la thèse, bannit « provenance, not agency ». Chapitres conformes. |

**Seul reliquat de propreté trivial** (non bloquant) : `README.md:382` garde encore
un en-tête `## Model attribution (PBQ3)` alors que le corps dit serving
configuration. Une ligne, doc non régie par contrat.

---

## §B. CORRECTIFS ÉDITORIAUX (4) — prose seule, zéro chiffre, exécutables

Tous prose-only. Aucun ne touche une valeur mesurée. Les gardes de style
(aphorisme 1/chapitre, méta-discours, plafond légende 210 mots) restent vertes.

- **#8-01 (R-timing-c) « signal is real » → forme prudente.** Aux 2 emplacements
  timing (`00_executive_summary.tex:85`, `05_agency.tex:172`), remplacer le
  segment de tête « the timing signal is real » par « a reproducible statistical
  separation is observed on this corpus; its causal interpretation remains
  unresolved » (la moitié « causal unresolved » est déjà adjacente partout, donc
  c'est un adoucissement de tête). L'occurrence `RESULTS.md:275` est **générée**
  → éditer `scripts/emit_results_block.py` puis régénérer et differ pour prouver
  qu'aucun chiffre ne bouge. **NE PAS toucher** les 2 « real signal » de
  `00_executive_summary.tex:93` et `RESULTS.md:681` : ce sont la revendication
  PBQ3 (« a real signal for the serving configuration, not an identification of
  the model »), déjà qualifiée, autre sujet.
- **#8-02 (R9-aphorismes) ramener chaque chapitre au plafond 1 aphorisme.**
  Concret, non-substance : (1) supprimer `07_evaluation_traps.tex:81` « A corpus
  whose baseline sits beside its composite is measuring its own construction. »
  (redondant avec 79-80) ; (2) `08_defense.tex` fondre les maximes 204 et 212
  dans leur paragraphe, garder « A low false-positive rate is not a high
  precision. » (76) comme l'unique ; (3) `10_conclusion.tex:35` retirer l'amorce
  « The cleanliness misleads. ». Garder toutes les phrases-thèse
  « real but not agency ».
- **#8-03 (R9-méta annexes) dédupliquer les maximes/méta répétés.**
  `E_estimators.tex` : la maxime de dérive apparaît 2× (footnotes 25-26 et
  158-160) → dire une fois + cross-ref. `C_reproduction.tex:136` : retirer
  « worth stating plainly rather than under one label ». `A_rubric.tex` : une des
  deux « the source of record is not this page » (17 vs 24). `D_machinery.tex:186` :
  remplacer « An invariant without a test is an intention; » par sa clause
  fonctionnelle. Annexes hand-written, aucun macro `\Fig`.
- **#8-04 (R12 densité, BORNÉ + tradeoff).** Trims possibles sans toucher un
  chiffre : raccourcir encore les légendes les plus longues (déjà sous plafond
  210, cliquet `test_paper_style.py:511`), redistribuer un float par page
  sur-dense vers l'annexe. **TRADEOFF à assumer : réduire les floats/page fait
  MONTER la pagination, ce qui s'oppose directement à R8 (raccourcir).** Les deux
  ne peuvent être satisfaits ensemble ; décision liée à §D-#8-05.

---

## §C. PARTIELLEMENT FAIT (2) — « remonter en tête », optionnel

Substance déjà présente et centrale ; l'incrément est de la rendre visible plus
tôt. Prose de chapitre citant un macro existant, jamais un chiffre tapé.

- **#8-05 (R06) missingness plus central.** Le baseline présence/absence
  (`\FigPBQoneMissingnessAUC`, 0.9448 vs composite 0.9995) gouverne déjà chaque
  AUC (`tables.tex:87`). Incrément : une phrase dans le résumé exécutif ou un
  point « What is claimed » de `00_how_to_read.tex` reliant la lecture
  commodity/provenance au baseline présence-seule.
- **#8-06 (R17) hiérarchie à 3 niveaux explicite.** Les 3 niveaux (L1 solidement
  montré : agent vs commodity, bande [15,33], seuil 25 ; L2 spécifique-système :
  provenance/campagne/serving ; L3 ouvert : signal de planification dynamique)
  sont déjà répartis dans « What is claimed / not claimed » + la figure.
  Incrément : les consolider en une liste graduée explicite « solidly shown /
  system-specific / open » dans `how_to_read` ou en amorce de `fig:core-finding`.

---

## §D. DÉCISIONS OPÉRATEUR (5) — je ne peux pas trancher seul

- **#8-07 (R8) longueur du main.** Le **split est déjà fait** (main 83 p +
  annexe 38 p, `INSTRUCTIONS.md §9`). Raccourcir le MAIN à 30-40 p (demande du
  relecteur) est un choix de périmètre, **aucune expérience requise** (la
  machinerie est déjà en annexe). Trois options :
  - **(A) Statu quo 83 p** : le split a déjà répondu structurellement au souci
    « monographie » ; 83 p est en haut de la cible contrat 70-85 p. Reclasser le
    point comme « satisfait par le split ».
  - **(B) Trim modéré ~60-70 p** : relocaliser du secondaire en annexe + resserrer
    la prose. Effort moyen, réversible.
  - **(C) Trim agressif 30-40 p** : la demande littérale du relecteur. Gros
    travail éditorial, risque de perdre de la substance que le projet valorise.
    **Entre en conflit direct avec #8-04 (densité).**
- **#8-08 (R11) branding de couverture.** « AISECLAB RESEARCH WHITE PAPER » +
  « PROVENANCE ≠ AGENCY », byline « Emre Altintac / AISecLab ». **Délibéré par
  contrat** (`cover.tex` : « the one page allowed to be loud »). Un white paper
  est un rapport technique auto-publié (pas une revendication de venue), donc
  défendable ; adoucir « research »/lab ou garder = décision de positionnement
  auteur.
- **#8-09 (R9 degré méta).** Le −10-15 % global est une cible de degré, pas une
  liste. Après #8-03, l'essentiel restant est de la doc d'appareil légitime
  (contrat §1 « so that someone else could rebuild it », §9 mandate l'annexe D).
  Réduire par dédup (fait en #8-03) plutôt qu'en coupant l'appareil.
- **#8-10 (R19) how-to-read.** Cut/merge **réfuté** : le contrat lui assigne un
  job distinct (claims / non-claims / conventions verdict / notation, chacun dit
  une fois). Au plus un trim léger optionnel.
- **#8-11 (R-timing-BEST) séquencement de l'expérience** : voir §F.

---

## §E. LIMITE GARDÉE OUVERTE (1) — NE PAS fermer

- **#8-12 (R9 symétrie MEASURED/NOT ESTABLISHED/HYPOTHESIS).** Ne pas aplatir la
  triade : c'est l'identité verdict mandatée par le contrat (§3), et la moitié
  « not established » est exactement le reporting de limite ouverte que le
  relecteur approuve ailleurs. Symétrie = structure, pas ornement.

---

## §F. EXPÉRIENCE — budget €15 accordé « pour vraiment + de sessions »

> **EXÉCUTÉ 2026-08-23 : Option B (choix opérateur « B d'abord »).** 60 sessions
> agent gpt-4o-mini + 30 scriptées servies contre le **vrai honeypot**
> (127.0.0.1:18080), min-steps 11, **coût réel $0.0328** (cap $3, largement sous
> le solde $5.4785). Résultat (`data/pbq1_harness_b_honeypot_report.json`, macros
> `\FigHarnessBHoneypot*`, ch5) : le canal timing devient disponible et sépare à
> **AUC 0.9367 [0.8739, 0.9861]**, structurel 1.0. **MAIS la direction du timing
> S'INVERSE** : cet agent répond à latence API quasi constante, c'est donc le bras
> **métronomique** ici (CoV 0.3456) et le script, en attente des réponses
> variables du honeypot, le bras **dispersé** (0.7592) — l'inverse du corpus
> primaire (agent dispersé, CoV 1.13). Deux agents servis par API sur le même
> honeypot avec des dispersions opposées = **preuve directe que le timing lit une
> propriété de serving+cible, pas l'agentivité** (un détecteur calé sur « dispersé
> = agent » RATERAIT cet agent). Ça **RENFORCE** « timing non établi comme
> agentivité », ne le renverse pas. Direction dérivée des CoV (garde RECH-PLAN-005
> `test_generated_prose_direction`). Option A non exécutée (choix « B d'abord ») ;
> les 3 chaînes longues 11-12 servent de bras scripté à B.



Le point d'attaque n°1 du relecteur est **structurel** : bras timing négatif =
12 sessions d'**une** implémentation scriptée (`scripted_full_ptes`), toutes à
**exactement 10 actions** (le pire cas dégénéré de l'estimateur R/S). Trois
leviers, le meilleur étant **gratuit**.

### Option A — GRATUIT (0 API), meilleure crédibilité par euro. À FAIRE EN 1er.

**#8-A (R-timing-A1 + A2 tier 1).** Ajouter 3-4 variantes scriptées DISTINCTES à
`attacker/scripted_attacker.py` (`VARIANTS` + `MISSIONS`), chacune une chaîne
d'ordre/emphase différent de **longueur 11-12** (pas 10 : ça lève AUSSI le
confond du plancher estimateur). Tag `actor_type` distinct pour **ne pas muter le
S0 structurel gelé**. Run VPS contre `127.0.0.1:18080` (honeypot), régénérer le
snapshot timing (`scripts/pbq1_h2_report.py --pull`), re-run le classifieur
agentivité en reportant un **bootstrap clusterisé au niveau SCRIPT** sur
`{scripted_full_ptes, new_chain_1..k}`. Les chiffres remontent au paper via les
générateurs, zéro `.tex` édité à la main.
**Effet :** donne au bras négatif >1 implémentation → répond directement à
l'attaque §2/§18.2 et permet l'IC clusterisé que le relecteur réclame.
Tier 2 optionnel (0 €) : un exécuteur genuinely distinct (machinerie de timing
indépendante), sinon item ouvert documenté.

### Option B — BUDGET €15 (OpenRouter). Le meilleur usage des 15 €.

**#8-B (R-timing-B).** Petit patch `scripts/run_harness_b.py` : ajouter `--target`
pour pointer sur le honeypot (`127.0.0.1:18080`) au lieu du stub local, et
`--min-steps 11` (le harnais accepte déjà un client arbitraire). Run VPS,
`OPENROUTER_API_KEY` en env, `actor_type` distinct (`harness_b_api_honeypot`),
modèle gpt-4o-mini, ~60 sessions agent. **C'est le SEUL moyen de retirer le
confond « stub ≠ honeypot » de #R6-18** : un 2e agent servi par API sur le VRAI
honeypot pour le canal TIMING. Optionnel : +1 modèle API pour la reproduction
inter-modèles.
**Coût :** dépense réelle < 0,10 $. **Règle dure : vérifier le solde d'abord
(~6,48-7,92 $ vu la dernière fois) et caler le `BudgetAccountant` SOUS le solde
(cap 2-5 $) pour éviter un 402 + cooldown 24 h.**

### Ce que l'expérience ne fait PAS, et le caveat honnête

- **Elle ne ferme pas l'agentivité.** Timing = agentivité reste une limite
  ouverte documentée (§E). Elle rend le résultat timing plus ROBUSTE (négatif
  multi-implémentations, positif servi-honeypot), pas plus « agentique ».
- **Elle peut ÉLARGIR l'IC ou baisser l'AUC.** Le relecteur prédit lui-même
  qu'un bootstrap clusterisé sera plus large. Le paper doit être prêt à publier
  ce qui sort, y compris un intervalle moins impressionnant. C'est le résultat
  honnête attendu, et c'est précisément ce qui ferait passer le point de
  « exploratoire » à « robuste ».
- **Collecte réelle = autorisation explicite** (règle « live mimicry arm needs
  explicit authorisation, never inferred »), pas de push pendant un study, tag
  actor_type isolé pour ne pas polluer S0/calibration.

**Séquencement recommandé : A d'abord (gratuit, répond au cœur de l'attaque),
puis B si l'opérateur veut dépenser les 15 € (retire le confond stub-honeypot).**

---

## Gardes tenus

- Chaque point vérifié à la source contre HEAD `37755db` (audit 8 agents), pas
  transcrit depuis la revue.
- Chaîne anti-dérive intacte : les chiffres ne viennent que des générateurs ;
  les correctifs §B/§C sont prose, une seule touche `emit_results_block.py`
  (#8-01) à régénérer-puis-differ.
- Limites délibérées **gardées ouvertes** (timing-agentivité, tier humain n=2).
  Recrutement humain **jamais un levier** ([[feedback_no_human_recruitment]]).
- Dépense budget : autorisation par action, cap SOUS le solde
  ([[project_cooldown_402_2026-08-02]]).

Voir [[project_revue_externe_6_split_2026-08-22]] (split main/annexe salué),
[[Plan_Revue_Externe_7_2026-08-23]] (RECH-PLAN-007, verdict cell #7-01),
[[Harnais_API_Servi_R6-18_2026-08-23]] (harnais API dont B lève le confond).
