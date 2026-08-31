---
type: recherche
date: 2026-07-31
status: mesure
id: RECH-ABL-001
tags: [pbq1, ablation, missingness, calibration, confound, features, resultat]
parent: [[Index_Recherche]]
---

# PBQ1 Restricted-Feature Ablation: How Much Separation Is Missingness?

**Script:** `scripts/pbq1_feature_ablation.py` (read-only)
**Tests:** `tests/test_feature_ablation.py`
**Measured:** 2026-07-31, production database, build `085d5e5`, active threshold **13.0**

> This document is in English. New research documents are written in English even
> though the surrounding corpus is French.

## The confound, stated plainly

`compute_lab_score` (`defensestack/ingester.py`) is additive and every term is
guarded by `if x is not None`. A feature the recording path never emitted is not
imputed, it simply contributes zero points. That is defensible engineering and it
is fatal to a naive reading of the class separation, because the two classes are
not instrumented the same way:

| Record family | Metric keys per record | Written by |
|---|---|---|
| AI agent session (`sessions`, `actor_type='ai_agent'`) | **51** | the instrumented ThreatSim harness |
| Synthetic human baseline (`external_ai_profiles`, `source='human_seed'`) | **12** | `scripts/seed_human_baseline.py` |
| Real human session (`sessions`, `actor_type='human'`) | **3** | the browser bootstrap, twice, on 2026-06-08 |

Between the AI corpus and the synthetic human baseline, 49 of the 61 observable
keys are structurally unavailable to the negative class. A score built by adding
optional terms therefore partly measures **which pipeline wrote the record**, not
how the actor behaved. This is the single strongest objection a reviewer can
raise against PBQ1, so the project publishes it as a result instead of waiting
for someone else to find it.

## How to reproduce

```
PYTHONPATH=. python scripts/pbq1_feature_ablation.py            # writes data/feature_ablation_<utc>_<sha>.json
python scripts/pbq1_feature_ablation.py --no-artifact           # print only
python scripts/pbq1_feature_ablation.py --db /path/to/other.db  # measure another database
```

The script loads the dataset through `analyzer.score_calibration.load_dataset`,
so the ablation cannot drift away from what calibration actually scores, and it
reads the active threshold through `defensestack/calibration_source.py`, never a
literal. It is read-only by construction: the measured database is opened with a
`mode=ro` URI, and the `init_db()` that `defensestack.ingester` runs at import is
redirected to an in-memory scratch database, so the script cannot create,
migrate, or write a table in the database it measures. The production numbers
below were produced by piping the script to the VPS interpreter with
`--no-artifact`, leaving nothing behind.

Caveat on provenance: run against the local checkout the same script reports a
threshold of **70.0**, because `data/calibration_state.json` there disagrees with
production. The number below (13.0) is the live one.

## Result 1: the calibration corpus as a whole

6388 samples, 6368 AI and 20 human. Inputs: 3299 `data/ioc_session_*.json`,
1744 `logs/sessions/*.jsonl`, 1331 rows from `sessions` (of 1739 AI rows; the
rest are dropped as aborted runs), 20 `human_seed` rows. Observable keys: AI 61,
human 12, shared 12, AI-only 49, human-only 0.

| Class | Space | n | min | median | max | below 13.0 |
|---|---|---|---|---|---|---|
| AI | full (61 keys) | 6368 | 13 | 75 | 100 | **0** |
| AI | restricted (12 shared keys) | 6368 | 6 | **25** | 70 | **70** |
| Human | full | 20 | 0 | 7 | 13 | 17 |
| Human | restricted | 20 | 0 | 7 | 13 | 17 |

The human class is byte-identical in both spaces, which is the confound in one
line: restricting the feature space costs the negative class nothing, because it
never had those features to begin with. The AI median falls from 75 to 25.

## Result 2: the `sessions` slice (1331 AI runs vs 20 seeds)

Restricted to the two families that a paper would actually compare, the picture
is sharper. Shared keys: 11. AI-only: 37. Human-only: 1.

| Class | Space | n | min | median | max | below 13.0 |
|---|---|---|---|---|---|---|
| AI | full (48 keys) | 1331 | 26 | 72 | 100 | 0 |
| AI | restricted (11 shared keys) | 1331 | **11** | **24** | 70 | **3** |
| Human seed | either space | 20 | 0 | 7 | 13 | 17 |

The one key the negative class holds exclusively is `backoff_regularity`, worth
up to 15 points and ranked second by individual AUC in
[[Calibration_ROC_AUC]]. No AI session has ever recorded it. Its discriminative
power is therefore an artefact of the seeding script, and its sign is the wrong
way round: it can only ever raise a *human* score.

## Result 3: the three keys real humans actually carry

The two real human sessions carry `actions_per_minute`,
`coefficient_of_variation` and `payload_entropy_bits`. Scored in the full space
they land at **11 and 23**, so one of the two is already above the active
threshold. Both are excluded from calibration entirely by the
`length(metrics) > 100` predicate in `load_dataset`: their metrics blob is 96
bytes.

Restricted to those three keys, the AI class collapses to min 7, median 15,
max 43, with 40 of 1331 runs below the threshold. That is the honest upper bound
on what can be claimed from behaviour that both pipelines actually observe today.

## Result 4: the missingness-only baseline

A classifier that reads no value at all, and predicts "AI" purely from the
presence of any `ptes_*` key:

| Metric | Value |
|---|---|
| Accuracy | **0.9951** |
| AUC | **0.9976** |
| TPR | 0.9951 |
| FPR | 0.0 |

Near-perfect, which is the point. Any AUC the behavioural scorer reports on this
corpus has to be read against a 0.9976 floor that contains no behaviour
whatsoever. The published composite AUC of 1.0 sits above a baseline that knows
only which ETL wrote the row.

## What this does and does not invalidate

- It does **not** show the behavioural signal is absent. In the restricted
  space the AI median is still 25 against a human median of 7, and 99% of AI
  runs stay above the operating point.
- It **does** show that the full-space figures (AUC 1.0, zero AI samples below
  threshold, FPR 0) cannot be quoted as evidence of behavioural discrimination.
  They are inflated by the instrumentation gap.
- It **does not** change the active threshold. 13.0 remains operator-approved
  and untouched; this script has no write path to the calibration state.

## The two remedies

1. **Instrument the human path to emit all 51 keys.** Preserves the full scorer
   and the published rubric. Requires fixing the human recording path first (the
   five `logs/sessions/human_session_*.jsonl` files on production are 0 bytes, so
   `extract_human_features.py` has nothing to read) and then collecting real
   sessions, see [[Collecte_Baseline]]. Cost is calendar time, not code.
2. **Freeze the scored feature set to the observable intersection.** Score only
   the keys both paths emit (11 today, 12 including the file-based AI corpus) and
   publish the restricted distribution as the headline result. Cheap and
   immediately honest, but it moves the AI median from 75 to 25, so the operating
   point and every downstream response band have to be re-derived rather than
   reused. Any new value must go through the two-tier candidate/active flow.

Remedy 1 is the better science, remedy 2 is the one available today. They are not
exclusive: publishing the restricted result now costs nothing and is the correct
disclosure regardless of which path the project takes afterwards.
