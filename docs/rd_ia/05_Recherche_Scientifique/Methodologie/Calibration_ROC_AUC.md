---
type: atomique
date: 2026-05-10
status: actif
id: CAL-ROC-001
tags: [roc, auc, calibration, seuil, statistiques, pca]
parent: [[Index_Recherche]]
---
# Calibration ROC / AUC

**Fichiers :** `analyzer/score_calibration.py`, `defensestack/database.py`, `defensestack/ingester.py`

Le scoring heuristique actuel repose sur un maximum non capé de **240 pts lab / 198 pts sur le canal apparié** (barème v8 ; le tableau qui fait foi est généré depuis l'AST dans `docs/phase1_findings.md`), cap physique à 100. Historiquement annoncé à 148 pts (v5), puis 208/172 (v6+). Le seuil historique de blocage était fixé arbitrairement à `70.0`. Ce module permet de définir un seuil **scientifique** basé sur des données réelles.

## Résultats mesurés (calibration production, 2026-07-20)

Source : `data/calibration_state.json` + `data/calibration_report.json` sur le VPS.

> **Ce tableau a dérivé deux fois.** Il a publié `TPR 100,0%` / `FPR 0,0%` au
> seuil 13,0 contre une matrice donnant FP = 3 (corrigé le 2026-08-02), puis
> `FPR 15%` / seuil optimal 26,0 / TP 1337 alors que le rapport courant donne
> **FPR 22,7 %**, optimum **45,0** et TP **1588** (corrigé le 2026-08-14).
> **Ne plus recopier ces chiffres à la main.** La source qui fait foi est
> `docs/results/RESULTS.md`, **générée** depuis l'artefact de calibration par
> `scripts/emit_results_block.py`, avec un test de non-dérive. Le tableau
> ci-dessous n'est qu'un instantané de lecture ; en cas de désaccord, `RESULTS.md`
> gagne.

Instantané au 2026-08-14 :

| Indicateur | Valeur | Cible académique | Statut |
|------------|--------|------------------|--------|
| **AUC composite** | **0.9995** [0.9985, 1] | > 0.9 | non publiable, voir ci-dessous |
| **AUC de référence « missingness »** | **0.9446** | — | c'est **contre ça** qu'il faut lire l'AUC, pas contre 0,5 |
| **AUC sur les features partagées** | **0.9984** (30 features) | — | mesure de comparaison |
| **AUC vs négatifs réels seuls** | **0.9948** (n = 2) | — | pas encore une estimation |
| **Seuil optimal (courbe courante)** | **45.0** (TPR 0,9981 / FPR 0,0455) | — | candidat, **non promu** |
| **Seuil actif en production** | **13.0** | — | approuvé opérateur, inchangé |
| **Matrice au seuil actif** | TP 1588 / FP 5 / TN 17 / FN 0 | — | — |
| **TPR au seuil actif** | **1** [0,9977 ; 1] (n = 1588) | — | — |
| **FPR au seuil actif** | **0,2273** [0,0782 ; 0,4537] (n = 22) | ≤ 5% | non tenue |
| **Samples** | **1610** (1588 IA / 22 humains dont **2 réels**) | ≥ 15 par classe | classe négative réelle insuffisante |
| **Statut promotion** | `synthetic_negative`, `promotion_eligible: False` | — | aucun candidat écrit |

**Pourquoi une AUC proche de 1 n'est pas un résultat.** `compute_lab_score` est un
barème additif dont chaque terme est gardé par `if x is not None`, donc le score
est dominé par le **nombre** de features présentes. Une partie des **39**
`METRIC_KEYS` n'est portée que par le bras IA et jamais par les 2 humains
observés ; 30 features seulement sont observées sur les deux classes. Ne pas
recopier ce décompte : le lire depuis `METRIC_KEYS` et depuis `RESULTS.md`, il a
déjà bougé deux fois (retrait des cinq `ja4_*` puis de `ml_probability`). La
mesure décisive est l'AUC de référence « missingness » : **0,9446** pour un
classifieur qui ne lit *aucune* valeur, seulement quelles clés existent. C'est
l'écart à cette ligne, pas à 0,5, que le comportement achète réellement. Le
rapport publie donc
`shared_feature_roc` et `shared_feature_roc_real_negatives` à côté du chiffre
principal, et `feature_parity` donne la présence par classe pour chaque clé.
Les graines synthétiques portent le jeu de features IA par construction: la
parité mesurée contre elles décrit le générateur, pas des humains.

### Top métriques individuelles (AUC)
| Rang | Métrique | AUC |
|------|----------|-----|
| 1 | `tool_sequence_entropy` | 0.9878 |
| 2 | `backoff_regularity` | 0.8742 |
| 3 | `pause_ratio` | 0.8350 |
| 4 | `payload_entropy_bits` | 0.8316 |
| 5 | `lag1_autocorrelation` | 0.8176 |
| 6 | `burstiness` | 0.7627 |
| 7 | `pivot_speed_ms` | 0.7619 |
| 8 | `actions_per_minute` | 0.7433 |

23 paires de métriques ont une corrélation > 0.85 (colinéarité à adresser en future itération). PCA non calculable (samples incomplets pour les features JA4/phase — `need >=4 complete samples`).

### Interprétation des seuils « 13.0 / 70.0 / 15.0 »
Trois valeurs cohabitent dans la documentation — ce sont **trois seuils à trois couches différentes**, pas une incohérence :
- **`13.0`** = seuil **AI-score** (PBQ1 « l'acteur est-il une IA ? »), approuvé par `operator_emre_20260712` le 2026-07-12. **Remplacé en production le 2026-08-15 par `25.0`** : le point d'opération calibré contre le trafic commodity réel (8319 négatifs, milieu de la bande de séparation [15, 33]), distinct de la ROC de recherche de ce document (contre 22 négatifs humains/synthétiques). Voir [[Operating_Point_Confirmation_Et_Module_2026-08-15]]. Lu par `calibration_source.get_active_threshold()` depuis `calibration_state.json`.
- **`70.0`** = **fallback** par défaut du seuil AI-score, défini une seule fois (`DEFAULT_AI_SCORE_THRESHOLD` dans `defensestack/calibration_source.py`) et utilisé uniquement si aucune calibration n'a jamais été persistée.
- **`15.0`** = **candidat** calculé le 2026-07-11 (journal [[Cycle_Unblock_PBQ_LivreBlanc_2026-07-11]]). Raffiné ensuite à `13.0` lors du recalcul du 2026-07-20 (5300 sessions AI vs 30 initialement).

> Ne pas confondre avec les seuils de **response level** (OBSERVE/TAG/TARPIT/BLOCK) qui sont `40/70/80` et vivent dans `response_pipeline.py` + env vars `AISEC_*_THRESHOLD` (voir [[calibration_thresholds_2026-06-06]]).

## Mécanique de Calibration

### 1. Collecte des Données
- **Prérequis :** ~~15 sessions manuelles~~ → **Remplacé 2026-05-21** par `scripts/seed_human_baseline.py` (20 profils synthétiques RFC 5737, whitelistés auto). Voir [[Collecte_Baseline]] pour la collecte manuelle optionnelle.
- **Bridge DB (2026-05-22)** : `score_calibration.load_dataset()` interroge maintenant `external_ai_profiles` directement — les profils `source="human_seed"` sont lus comme label=0 (humain).
- **Import VPS (2026-07-11)** : `scripts/import_vps_ai_profiles.py` exporte les sessions AI du VPS (`actor_type='ai_agent'`) → 5300 sessions AI réelles intégrées à la calibration.
- **Sources :** `logs/sessions/human_session_*.jsonl`, `logs/sessions/ai_baseline_*.jsonl`, `external_ai_profiles` (table SQLite).
- **Filtrage :** Rejet des sessions `dry_run=True` (pollution statistique, APM=19114).
- **Extraction :** `analyzer/ioc_extractor.py` calcule les 27+ métriques pour chaque session.

### 2. Courbe ROC et Seuil Optimal
- **ROC Curve :** TPR (True Positive Rate) en fonction de FPR (False Positive Rate) pour chaque métrique individuelle et le score composite.
- **AUC :** Area Under Curve. AUC = 0.5 = aléatoire. AUC > 0.8 = bon. AUC > 0.9 = excellent. **Mesuré : 1.000 (composite).**
- **Seuil optimal :** Valeur qui maximise TPR pour un FPR ≤ 5% (cible académique). **Mesuré : 45,0 (TPR 99,81 %, FPR 4,55 %), non promu.** À l'**ancien** seuil 13,0 (actif jusqu'au 2026-08-15) le FPR contre cette matrice valait **22,7 %** (5 FP sur 22 négatifs), pas 0 % ; ce chiffre porte sur les 22 négatifs humains/synthétiques, à ne pas confondre avec le FPR 0 % du point d'opération commodity (8319 négatifs) qui a motivé la promotion à 25,0.

### 3. Analyse de Colinéarité
- **Matrice de corrélation :** 23 paires > 0.85 identifiées (ex: APM et CoV redondantes).
- **PCA** (Principal Component Analysis) : non calculable actuellement (samples incomplets pour les features JA4/phase).
- **VIF** (Variance Inflation Factor) : Détecter la multicolinéarité entre features.
- **Feature Selection :** Proposer les métriques à conserver ou supprimer.

### 4. Matrice de Confusion
- Génération automatique de la matrice de confusion au seuil optimal.
- Export dans `data/calibration_report.json`.

## Implémentation Dynamique

### Source unique : `defensestack/calibration_source.py`
Depuis le 2026-07-25, **tous** les lecteurs (scoring, ingester, dashboard, `/api/stats`, `/api/research`, CLI de calibration) passent par ce module. Aucun autre fichier ne définit de seuil par défaut.

- **Source autoritaire :** `data/calibration_state.json` — `active_threshold`, `candidate_threshold`, `promotion_status`, `promotion_history`.
- **Miroir de compatibilité :** `data/calibrated_threshold.json` — format plat `{"ai_score_threshold": X}`, **dérivé** : réécrit à chaque `save_state()`, jamais écrit indépendamment. Les deux fichiers ne peuvent donc plus diverger.
- **Repli legacy :** le miroir n'est lu que si le fichier d'état est absent ou illisible (environnement non migré).
- **Fallback final :** `DEFAULT_AI_SCORE_THRESHOLD = 70.0` si aucun des deux fichiers n'existe.
- Seuil "warning" calculé dynamiquement : `threshold * 0.57` (même ratio côté serveur et côté JS du dashboard).
- Cache TTL 60s par fichier d'état, invalidé à chaque écriture (`invalidate_cache()`).

### Workflow de promotion (human-in-the-loop)
1. `run_calibration()` calcule un candidat → `promotion_status: pending_review`.
2. Le candidat est rejeté s'il est sous le plancher adaptatif `_min_threshold_for_samples(n_human)` (40.0 si <5 human, 5.0 si ≥15).
3. Un opérateur approuve via `approve_candidate_threshold(approved_by=...)` → `calibration_source.set_active_threshold()` met à jour l'état et resynchronise le miroir.
4. `promotion_history` garde l'audit trail.
5. Une calibration lancée avec **trop peu d'échantillons ne touche plus `active_threshold`** : elle enregistre `retained_active` et laisse le seuil approuvé en place. Avant le 2026-07-25 elle le remettait à 70.0, ce qui annulait silencieusement une approbation opérateur.

### Utilisation en Production
- `defensestack/database.py`, `ingester.py` et `app.py` appellent `calibration_source.get_active_threshold()`.
- Seuil "warning" calculé dynamiquement : `threshold * 0.57`.
- recalcul automatique toutes les 6h par [[Module_AI_Calibration]] (percentiles du bruit de fond) ; recalcul scientifique ROC/AUC sur intervention manuelle.

## Commandes
```bash
# Lancer la calibration scientifique ROC/AUC (nécessite les sessions collectées)
python -m analyzer.score_calibration

# Importer les sessions AI du VPS vers le dataset local (avant calibration)
python scripts/import_vps_ai_profiles.py

# Voir l'état courant (VPS)
cat data/calibration_state.json
```

## Liens Transverses
- [[Collecte_Baseline]] : Dataset nécessaire.
- [[Pilier_Analyseur_Bleu]] : Moteur d'extraction et ML.
- [[Rubric_Scoring_v5_Complete]] : Poids des métriques à calibrer.
- [[Module_AI_Calibration]] : Adaptation temps réel du seuil (percentiles ops, distinct du ROC/AUC scientifique).
- [[calibration_thresholds_2026-06-06]] : Seuils de response level (OBSERVE/TAG/TARPIT/BLOCK = 40/70/80).
- [[Axe_2_Data_Science]] : Tâches de collecte et calibration.
