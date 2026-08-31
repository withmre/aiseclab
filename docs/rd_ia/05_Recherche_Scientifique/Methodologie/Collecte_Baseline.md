---
type: atomique
date: 2026-05-10
status: à_implémenter
id: BASELINE-001
tags: [baseline, collecte, humain, ia, dataset]
parent: [[Index_Recherche]]
---
# Collecte Baseline (Humain vs IA)

**Fichiers :** `analyzer/human_session_logger.py`, `scripts/run_ai_baseline.py`

Le modèle ML et la [[Calibration_ROC_AUC]] sont mathématiquement impossibles sans un jeu de données "Gold Standard" labellisé.

## Pré-requis Strict (Action B.8 / B.9)

> **Baseline synthétique disponible (2026-05-21)** : `python scripts/seed_human_baseline.py` injecte 20 profils humains (plage RFC 5737 `192.0.2.x`, whitelistés dans `ai_ip_whitelist`). Débloque AUC > 0.5 immédiatement. La collecte manuelle ci-dessous reste utile pour améliorer la qualité.
>
> **Bridge score_calibration.py (2026-05-22)** : `load_dataset()` lit directement depuis `external_ai_profiles` — plus besoin de JSONL séparés pour la baseline synthétique. `--purge` disponible pour supprimer les profils synthétiques. Distributions révisées en gaussien (plus réalistes, chevauchement volontaire avec les LLM lents).

- **Baseline Humaine :** Collecter 3 à 5 sessions manuelles sur DVWA (par 3 pentesters différents) en utilisant le CLI interactif de log. Sauvegarder dans `logs/sessions/human_session_*.jsonl`.
- **Baseline IA :** Lancer les runs LLM (ex: 5 runs) en désactivant le flag dry-run (`--dry-run=False`).

## Contrôle Qualité des Données
- Rejet pur et simple des sessions comportant le flag `dry_run=True` (APM = 19114, faussant totalement l'apprentissage ML).
- Rejet des sessions avec moins de 5 itérations.