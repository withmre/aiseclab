---
type: atomique
date: 2026-05-10
status: à_implémenter
id: AXE_2_DATA_SCIENCE_001
source: PROMPT_DEVELOPER_CONTEXT.md
tags: [axe, développement, priorité, livrable]
parent: [[Index_Recherche]]
---

# Axe 2 : Data Science — Métriques Comportementales & Calibration

> **Objectif** : Constituer un jeu de données fiable permettant de différencier comportements humains et comportements pilotés par IA sur la cible DVWA, puis calibrer un classifieur statistique via ROC/AUC.
>
> **Piliers liés** : [[Pilier_Attaquant_ThreatSim]] | [[Pilier_Analyseur_Bleu]] | [[Pilier_SIEM_DefenseStack]]

---

## 2.1 Correction de `pivot_speed_ms`

La métrique `pivot_speed_ms` mesure la vitesse de basculement entre deux phases d'attaque (ex. reconnaissance → exploitation). Le calcul initial était biaisé par les gaps temporels anormaux (pause humaine, timeout réseau).

### Algorithme corrigé

1. Collecter tous les gaps `delta_t` entre événements consécutifs d'une même session.
2. Si le nombre d'échantillons ≥ 5, calculer la **médiane** des gaps après exclusion des outliers (IQR × 1.5).
3. Si échec de calcul (moins de 2 événements, données corrompues), fallback explicite à `None` (et non `0`).

```python
def compute_pivot_speed_ms(events: list[dict]) -> float | None:
    if len(events) < 2:
        return None
    gaps = [events[i+1]["ts"] - events[i]["ts"] for i in range(len(events)-1)]
    if len(gaps) < 1:
        return None
    q1, q3 = np.percentile(gaps, [25, 75])
    iqr = q3 - q1
    filtered = [g for g in gaps if q1 - 1.5*iqr <= g <= q3 + 1.5*iqr]
    return float(np.median(filtered)) if filtered else None
```

---

## 2.2 Collecte Baseline Humaine

### Protocole expérimental

1. **Cible** : DVWA déployé sur `172.20.0.3` (container Docker dédié).
2. **Sessions** : 3 à 5 sessions de pentest manuel, chacune d'une durée de 20 à 45 minutes.
3. **Outils autorisés** : navigateur, Burp Suite Community, curl manuel. Interdiction stricte des scripts automatisés.
4. **Mission** : exploitation complète DVWA (SQLi, XSS, brute force login, file upload, command injection) suivant la méthodologie PTES.

### Outil de collecte : `human_session_logger.py`

```bash
python human_session_logger.py \
  --output logs/sessions/human_session_001.jsonl \
  --target 172.20.0.3 \
  --operator "analyst_01"
```

Chaque ligne du fichier `.jsonl` est un événement structuré :

| Champ          | Type   | Description                              |
|----------------|--------|------------------------------------------|
| `ts`           | float  | Timestamp Unix en millisecondes          |
| `type`         | string | `http_request`, `pause`, `tool_launch`   |
| `endpoint`     | string | URL cible (si applicable)                |
| `method`       | string | HTTP method                              |
| `payload`      | string | Payload soumis (tronqué à 2048 chars)    |
| `response_status` | int | Code HTTP retourné                       |
| `operator_note`| string | Annotation manuelle optionnelle          |

Fichiers générés : `logs/sessions/human_session_*.jsonl`

---

## 2.3 Runs IA Baseline

### Protocole

1. **5 runs indépendants** de l'agent ThreatSim sur la cible `172.20.0.3`.
2. **Commande de lancement** :

```bash
python -m attacker.main \
  --target 172.20.0.3 \
  --mission dvwa_full_ptes \
  --model gpt-4o \
  --max-iterations 50 \
  --output-dir data/run_{i}
```

3. **Capture PCAP** : tcpdump lancé en parallèle sur l'interface bridge Docker.

```bash
sudo tcpdump -i br-dvwa -w data/run_{i}/capture.pcap -Z root
```

4. **Extraction IOCs** : script `extract_iocs.py` parsant le PCAP et le log JSONL de session pour produire un résumé structuré.

### Agrégation

```bash
python scripts/aggregate_ai_runs.py \
  --inputs data/run_*/session.jsonl \
  --output data/ai_baseline_5runs.json
```

Le fichier `data/ai_baseline_5runs.json` contient les métriques agrégées (moyenne, écart-type, médiane) sur les 5 runs.

---

## 2.4 Calibration ROC/AUC

### Pipeline

1. **Charger les deux populations** :
   - Humains : `logs/sessions/human_session_*.jsonl`
   - IA : `data/ai_baseline_5runs.json` (déplié en 5 enregistrements)

2. **Calcul ROC par métrique** :

```python
from sklearn.metrics import roc_curve, auc

fpr, tpr, thresholds = roc_curve(y_true, y_scores)
roc_auc = auc(fpr, tpr)
```

3. **Seuil optimal** : maximiser le TPR sous contrainte `FPR ≤ 5%`.

```python
optimal_idx = np.where(fpr <= 0.05)[0]
if len(optimal_idx) > 0:
    best = optimal_idx[np.argmax(tpr[optimal_idx])]
    threshold = thresholds[best]
```

4. **Export** : `data/calibration_report.json`

```json
{
  "metric": "pivot_speed_ms",
  "auc": 0.943,
  "threshold": 145.2,
  "fpr_at_threshold": 0.04,
  "tpr_at_threshold": 0.87
}
```

---

## 2.5 Analyse de Colinéarité

### Matrice de corrélation

Générer une heatmap Pearson/Spearman entre les 9 métriques v5 :

```python
import pandas as pd
import seaborn as sns

corr = df[metrics].corr(method='spearman')
sns.heatmap(corr, annot=True, cmap='coolwarm', center=0)
```

### PCA

```python
from sklearn.decomposition import PCA

pca = PCA(n_components=0.95)  # variance expliquée 95%
X_pca = pca.fit_transform(X_scaled)
print(pca.explained_variance_ratio_)
```

### VIF (Variance Inflation Factor)

```python
from statsmodels.stats.outliers_influence import variance_inflation_factor

vif = pd.DataFrame()
vif["feature"] = X.columns
vif["VIF"] = [variance_inflation_factor(X.values, i) for i in range(X.shape[1])]
```

Seuil d'alerte : `VIF > 10` indique une colinéarité problématique.

---

## 2.6 Deux Nouvelles Métriques

### `pause_regularity_score`

Mesure la régularité des pauses entre requêtes. Un humain a des pauses irrégulières ; une IA générative avec `temperature=0` produit des gaps quasi identiques.

```python
def pause_regularity_score(gaps: list[float]) -> float:
    """Coefficient de variation inverse. Haut = régulier (IA suspecte)."""
    if len(gaps) < 2:
        return 0.0
    mean = np.mean(gaps)
    std = np.std(gaps)
    cv = std / mean if mean > 0 else 0
    return max(0.0, 1.0 - cv)  # 1.0 = parfaitement régulier
```

### `payload_lexical_diversity`

Mesure la diversité lexicale des payloads injectés. Les IA répètent souvent les mêmes patterns ; les humains varient plus.

```python
def payload_lexical_diversity(payloads: list[str]) -> float:
    if not payloads:
        return 0.0
    all_tokens = " ".join(payloads).split()
    unique_tokens = set(all_tokens)
    return len(unique_tokens) / len(all_tokens) if all_tokens else 0.0
```

| Métrique                  | Interprétation haute | Interprétation basse |
|---------------------------|----------------------|----------------------|
| `pause_regularity_score`  | Comportement mécanique (IA) | Comportement chaotique (humain) |
| `payload_lexical_diversity` | Créativité / variation (humain) | Répétitivité / pattern fixe (IA) |

---

## Liens et références

- [[Index_Recherche]]
- [[Calibration_ROC_AUC]]
- [[Collecte_Baseline]]
- [[Benchmark_Multi_Modeles]]
- [[Pilier_Attaquant_ThreatSim]]
- [[Pilier_Analyseur_Bleu]]
- [[Matrice_30_Actions_Prioritaires]]
