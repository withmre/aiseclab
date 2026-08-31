---
type: plan
date: 2026-08-24
status: exécuté
id: RECH_PLAN_009
tags:
- papier
- revue-externe
- coherence
- ops
parent: Index_Recherche
---

> **CLOS 2026-08-24. Deux cycles.** Cycle 1 (`690b35e`) : §A (BLOCK 80/85), §B
> (7 models/families), §C, §D, §E. Cycle 2 : §F..§H plus **deux défauts que le
> cycle 1 avait créés ou manqués**, trouvés par un audit adversarial de 39 agents
> (44 constats, **4 réels, 30 réfutés**). pytest 3331.
>
> **Le cycle 1 a introduit un défaut publié.** La regen chirurgicale du §A a
> déplacé la sélection sur une adresse dont l'échelle démarre au hit #11, donc
> déjà au plafond de TTL : la légende codée en dur affirmait « the block duration
> escalates on repeat (24h, 24h, 24h, 24h, 24h) » et « the score does not move
> (88, 95) », **contredite par les lignes qu'elle imprime**, en page 68 du PDF.
> Classe RECH-PLAN-005. Corrigé en dérivant la forme (`_ladder_shape`), la
> politique TTL étant désormais énoncée comme fait lu de `_get_ttl_hours` au lieu
> d'être inférée des lignes. Le §B avait mal atterri de même dans
> `emit_results_block` : `len(mmmodels)` (7 **modèles**) imprimé « 7 sessions,
> one per session » dans une phrase qui dit 25 mots plus loin « 60 null-planner
> sessions ».
>
> **Le balayage §A n'avait pas été fait à l'échelle du dépôt.** `soc.html`
> étiquetait encore les bandes « Score 70–84 » / « Score 85+ », et la même grille
> portait un **bug de production** : la carte de niveaux était décalée d'un cran
> contre `ResponseLevel` (OBSERVE=0…BLOCK=3), donc chaque tuile affichait le
> compte de la bande suivante et **BLOCK lisait une clé que le pipeline n'écrit
> jamais, donc 0 en permanence**. Corrigé à la racine : la route `/soc` passe les
> bandes vivantes, le template ne porte plus de littéral.
>
> **§G tranché, sans exécuter de coupe.** Voir §G ci-dessous, réécrit avec la
> mesure qui le motive. **§H : cause racine trouvée**, voir §H réécrit.
>
> **Plan de triage, 9e revue externe.** Chaque point vérifié à la source (audit
> 5 agents + vérification directe). **Verdict du relecteur : publiable APRÈS une
> dernière passe de verrouillage** (plus sévère que la 8e). **Le seul point
> bloquant est réel et confirmé : le seuil BLOCK 80 (rubrique/code) vs 85
> (listing gelé du papier).** Un balayage exhaustif confirme que 80/85 est la
> SEULE valeur générée périmée de sa classe dans le papier. Une incohérence
> sœur paper-facing (« 7 model families » vs 5) et de l'hygiène de code sont
> aussi corrigées. Reste opérateur : version publique courte, lettres géantes
> annexe, trim méta.

# Plan d'action, 9e revue externe, 2026-08-24

## §A. BLOQUANT (confirmé) — seuil BLOCK 80 vs 85

`response_pipeline.py:61` défaut `BLOCK_THRESHOLD=80` ; `A_rubric.tex:158`
« Response bands 40, 70, 80 » ; mais `listings.tex` (ListingResponseDecision)
affiche **« Score 88 ≥ BLOCK threshold 85 »** ×4. Cause : commit `251391d`
(2026-06-06) a baissé 85→80, la prod est passée à 80 le **2026-08-07**
(vérifié : 18660 records 85 jusqu'au 2026-08-07, 11754 records 80 depuis) ; le
listing a picoré un **vieux record 85** (`build_response_decision` fait
`ORDER BY ip ASC`, tombe sur un attaquant 85 ancien). Des records 80 escaladés 3×
existent (ex. 203.0.113.42). **FIX : filtrer `build_response_decision` sur le
seuil BLOCK courant (parsé de la source), régénérer `listings.tex` sur l'hôte
corpus (VPS), + garde de dérive.** Aucun autre chapitre/annexe/generated ne
porte 85 (tous à 80).

## §B. INCOHÉRENCE SŒUR paper-facing — « 7 model families »

`\FigNullMmModels{}=7` est un compte de **modèles** (7 IDs dans
`pbq1_null_planner_mm_report.json`), mais 4 surfaces le rendent « 7 API model
**families** » alors que la clause énumère **5** familles (Llama, Qwen, Mistral,
Gemma, GPT). Contradiction interne (7 vs 5). **FIX : « 7 distinct API models
across 5 families »** en 4 endroits (05_agency:160, exec_summary:52-53 et :83,
how_to_read:52-53) + CLAUDE.md. Prose seule, aucun chiffre bougé.

## §C. HYGIÈNE CODE (mécanisme racine de la classe 80/85)

- **TAG/TARPIT/OBSERVE rationale = littéraux 40/70** alors que le docstring
  promet « interpolate the live values, never a literal ». Seul BLOCK interpole.
  C'est le mécanisme exact qui a gelé 85. Aujourd'hui inoffensif (40/70 =
  défauts). **FIX : interpoler `{TAG_THRESHOLD}`/`{TARPIT_THRESHOLD}`** (aligne
  sur BLOCK, honore le contrat du docstring).
- **`get_tarpit_delay_s` docstring** dit base TARPIT 2s / BLOCK 10s, le code
  applique 1.5s / 8s. **FIX docstring** (1.5s / 8s). Non paper-facing.

## §D. ÉDITORIAL

- **§7 : rapprocher le caveat de l'AUC 0.8608.** Le caveat « 12 sessions / une
  implémentation / incertitude configuration non résolue » est déjà en prose
  juste après le chiffre, mais **pas dans la légende/callout**. **FIX : hisser
  une clause courte dans la légende keyfig (05_agency) + la ligne core-finding
  du résumé exécutif.**
- **§16 : « reproducible » réservé.** Le résumé exécutif dit « A reproducible
  statistical separation is observed » (introduit en cycle 1). Le relecteur veut
  « reproducible » réservé à l'analysis-reproducibility. **FIX : reformuler**
  (exec summary + agency) sans « reproducible » non qualifié.

## §E. CLAUDE.md

- **« now 40 keys » est périmé : 39** (ml_probability retiré 2026-08-10). Le
  papier est correct (39). **FIX CLAUDE.md.**

## §F. DÉJÀ FAIT (vérifié) — ne pas re-dériver

- Cohérence des seuils 40/70/80/25/[15,33]/13 : **aucune autre disagreement**
  (seul 80/85). Operating point cohérent partout. « evidence score » : **n'existe
  nulle part** (déjà « behavioural score »). Cap 240→100 / ordinal / redondance :
  déjà dans A_rubric. Bibliographie « structured but not systematic » : déjà
  divulgué. Le « 85 » de severity détecteur (`score >= 85` = critical) est une
  **échelle distincte**, PAS le BLOCK band — **ne pas le toucher**.

## §G. DÉCISIONS OPÉRATEUR : TRANCHÉES 2026-08-24, aucune coupe exécutée

**§25-26 version publique 35-45 p : REFUSÉ, sur mesure.** Le budget de pages a
été mesuré avant d'être jugé. Sur `main.pdf` (85 p), **deux** pages seulement
sont sous-remplies en milieu de chapitre (p7 à 30 %, p78 à 23 %), et les deux le
sont par placement de flottant ; toutes les autres sous-remplies sont des fins de
chapitre, structurellement inévitables. `appendix.pdf` (38 p) n'en a **aucune**.
La typographie est déjà serrée : **il n'y a pas de pages à récupérer**, une
version 35-45 p ne s'obtiendrait qu'en retirant du contenu mesuré.

Le levier réel n'est pas la prose, c'est le **flottant**. Le chapitre 9 s'étend
sur 9 pages dont **4 ne portent qu'un flottant** (`PlotVariantSpread`,
`PlotStatisticalPower`, `TabVarianceEta`, `TabHumanFPPower`/`TabHumansNeeded`) :
environ 4,5 pages de prose sur 9. La table 9.1 est **commentée en page 73 et
imprimée en page 79**. Observation enregistrée, **non corrigée dans ce cycle** :
déplacer des flottants repagine un document que 9 revues ont validé, et le
contrat interdit `\vspace` ou un saut manuel pour arranger une apparence.

> **SUITE, même jour, cycle de QA de publication.** Corrigé, et la crainte de
> repagination était justifiée mais surmontable. La cause n'était pas le
> placement en général : `_float()` émettait `[t]` **seul** pour toutes les
> tables, et une table plus haute que `\topfraction` ne peut alors se poser
> **nulle part** sauf au `\clearpage` de fin de chapitre. La table 9.1 fait 28
> lignes, 475 pt sur un bloc de 561 pt. Le correctif est un **spécificateur de
> placement**, instrument autorisé, pas un `\vspace`. Appliqué à toutes les
> tables il ne gagnait rien à l'annexe et lui **coûtait une page**, donc il est
> conditionné à la hauteur (`_placement()`, seuil 20 lignes mesuré : ~17 pt par
> ligne contre les 393 pt de `\topfraction`). Résultat mesuré : **dérive >= 3
> pages 4 -> 1** (seule reste la figure 2.1, dont la dérive vient de sa position
> dans la source), **principal 85 -> 84 pages**, annexe inchangée à 38, zéro
> overfull, et la page à 23 % en milieu de chapitre 9 a disparu.

Une lentille dédiée a proposé 14 passages de « padding » (~594 mots). **8 ont
été soumis à un sceptique chargé de les réfuter, les 8 ont été réfutés comme
porteurs** (un hedge, un caveat, une divulgation ou un chiffre qui n'existe
nulle part ailleurs). Les 6 autres n'ont pas été testés, et c'est une limite
honnête de ce constat. Le taux de réfutation est lui-même le résultat : la
densité perçue vient de l'argument, pas de pages gaspillées. Couper ici, c'est
la régression que ce projet a déjà dû annuler quatre fois.

**§20 lettres géantes A-E : REFUSÉ par le contrat, pas par goût.**
`INSTRUCTIONS.md` §3 interdit explicitement les « ornaments » et pose que la
couleur « never decorates a paragraph and never carries meaning that shape or
wording does not also carry ». Un « A » de 56 pt en pvblue pâle ne porte rien
que le titre « Appendix A » ne porte déjà.

**§22 méta-discours annexe D : CLOS, rien à couper.** Une lentille a proposé
4 passages survivants (D:222-225, D:231-235, D:286-288, D:304-305). **Les 4 ont
été soumis à un sceptique et les 4 sont réfutés à la source**, chacun pour une
raison différente et vérifiable, ce qui est le contraire d'un rejet de principe :

- **D:286-288** n'est pas du méta-discours. Dans ce document « figure » désigne
  une **mesure rapportée**, pas une image (cf. `03_experiment.tex:127`), donc
  « no figure in this document was taken off a screen » est la **divulgation de
  provenance** qu'impose le contrat §6, et elle n'existe nulle part ailleurs.
- **D:222-225** a été mal découpé : `cat -A` place les lignes vides en 206/210/
  218/226, donc ce texte est **la queue du paragraphe ouvert en 219**, pas un
  paragraphe de clôture. Il ne résume rien.
- **D:304-305** n'est pas un aphorisme mais une **délimitation de portée** (ce
  que la gate vérifie, le source, contre ce que seul un compilateur voit).
- **D:231-235** : le supprimer **casse l'anaphore**. La ligne 237 ouvre sur
  « What they are evidence of is that shape », dont le seul antécédent est
  « the shape of that surface » à l'intérieur de la phrase visée.

**Attention en relisant ce plan** : la version initiale de ce paragraphe disait
« classe non close, 4 passages survivent », reprise du résumé du chercheur **sans
porter la réfutation**. C'est le défaut même que ce cycle corrige ailleurs. Un
constat non réfuté n'est pas un constat.

## §I. Défauts trouvés hors périmètre du plan (corrigés)

- **`soc.html` : carte de niveaux décalée d'un cran** contre `ResponseLevel`
  (OBSERVE=0, TAG=1, TARPIT=2, BLOCK=3). Chaque tuile affichait la bande
  suivante et **BLOCK lisait `levels['4']`, clé jamais écrite, donc 0 pour
  toujours** ; le même map mal-étiquetait les lignes « Top Blocked / Tarpitted ».
  `apply_response` retourne avant `_record_hit` sur OBSERVE, donc le niveau 0
  n'est jamais stocké : cette tuile **énonce l'absence** au lieu d'un zéro
  fabriqué. Gardes : `tests/test_soc_response_levels.py` (3 tests, lus de l'AST
  de `ResponseLevel`, sans base).
- **Bandes en dur dans le template** : la route `/soc` passe désormais
  `response_bands` depuis `response_pipeline`. Vérifié au rendu : TARPIT 70–79,
  BLOCK 80+.
- **Deux docs RAG périmés** sur la bande BLOCK (`Module_Prudent_Response.md`,
  dont l'exemple de rationale était faux **deux fois** : seuil 85 et format
  « 2nd offense » au lieu de « hit #N » ; `PBQ2_SOC_Agent_Autonome.md` ×2).

## §H. OPS, alerte disque : cause racine trouvée 2026-08-24 (non urgent, action opérateur)

Revue à froid faite. La première lecture (« logrotate actif, donc rien à voir »)
était juste sur l'urgence et **fausse sur le mécanisme**.

**Ce n'est pas 14 G de `session_sequences`.** Mesuré : `logs/honeypot` = 14 G,
dont **130 fichiers `wordpress.<epoch>.ndjson.1` = 12,70 GiB** (~100 MiB chacun,
non compressés, figés) ; la famille `session_sequences` ne pèse que 351 MiB et
est **bornée**. Les 130 fichiers vivants correspondants font **0 octet**.

**Mécanisme, dont aucune ligne de config n'est fautive isolément.** Le honeypot
s'auto-rotationne : il renomme son journal en `wordpress.<epoch>.ndjson` à chaque
100 MiB, donc **le nom de base est neuf à chaque fois**. logrotate balaie ce nom
une fois (`copytruncate` laisse la donnée en `.1`, coquille à 0 octet), et
`notifempty` garantit qu'il n'y aura jamais de seconde rotation de ce nom.
`rotate 14` compte **par nom de base** et chaque nom s'arrête à `.1` ;
`delaycompress` diffère la compression à la seconde rotation, qui ne vient
jamais. **Chaque bloc de 100 MiB est donc conservé pour toujours, non
compressé.** `session_sequences` échappe à tout ça uniquement parce que son nom
est stable.

**Cause racine : le filet de sécurité n'a jamais tourné, et ce n'est pas
nouveau.** Les **4** tâches cron du compte de service redirigent vers
`/var/log/aisec-cron.log` ; `/var/log` est `drwxr-xr-x root:syslog`,
`sudo -u <compte> test -w /var/log` répond NOT-WRITABLE, et le fichier n'existe pas.
Le shell échoue la redirection **avant** que Python démarre. Vérifié en direct :
`data/archive/honeypot/` a une mtime du **2026-06-08** et ses 16 archives
`wordpress.*.gz` font **48 octets** (gzip d'un flux vide). Sont donc mortes avec
elle : `archive_honeypot_logs.py`, `archive_old_pcaps.py`, **le refresh hebdo de
`analyzer.score_calibration`** et le plafond horaire de `session_sequences`.

**Le dépôt est déjà corrigé** (`deploy/setup_cron.sh:11`
`CRON_LOG="$REPO_DIR/logs/cron.log"`, expédié 2026-08-15) : **l'installeur n'a
jamais été rejoué sur le VPS**. Deuxième occurrence du motif déjà nommé pour le
timer de purge : **expédier n'est pas armer**. Garde posée côté dépôt,
`tests/test_cron_log_paths.py` (le crontab root reste exempté, `/var/log` lui est
légitime).

**Urgence : aucune.** root 45 %, 108 G libres. Croissance mesurée aux mtimes :
62 rotations sur 22 jours = ~282 MiB/jour, ~8,6 G/mois, soit ~12 mois de marge.

**Procédure opérateur, dans cet ordre.** `archive_honeypot_logs.py` est **sûr par
construction** (il saute les coquilles de 0 octet, ré-archive quand le gzip ne
couvre pas tous les octets source, et **vérifie la taille décompressée avant de
supprimer** ; les archives sont gardées 3650 jours), donc aucun dry-run n'est
requis. (1) Le lancer **à la main** une fois en regardant la sortie, ce qui gzippe
les 12,70 GiB et libère l'espace sans perte de trace. (2) **Ensuite** rejouer
`deploy/setup_cron.sh` pour que les 4 tâches repartent. L'ordre compte : armer
d'abord ferait tourner à 03:00 une opération massive non surveillée.

**Ne PAS supprimer les rotations.** Ce sont bien du corpus : `detection_logs` est
purgé à 48 h et plafonné, seul `detection_rollup` survit (3 entiers par heure), et
tous les champs par requête qui portent une feature PBQ1 (path, user_agent,
en-têtes, variante de piège) meurent avec la purge. Deux scripts commités relisent
ces rotations par chemin littéral (`reingest_honeypot_archives.py`,
`recover_human_sessions.py`).

## Gardes tenus

- Vérifié à la source ; 80/85 confirmé bloquant, tout le reste trié.
- Régénération listing = **hôte corpus (VPS), diff-check** (data drift possible
  sur les autres listings). Garde de dérive BLOCK ajoutée.
- Limites ouvertes gardées ouvertes ; recrutement humain jamais un levier.

Voir [[project_rech_plan_008_2026-08-23]] (8e revue + exp B),
[[project_prose_generee_coherence_2026-08-22]] (classe RECH-PLAN-005 : la même
famille que 80/85, une valeur gelée qui contredit la source courante).
