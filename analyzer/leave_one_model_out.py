"""Leave-one-model-out: does the agent-vs-script boundary hold on an unseen model?

Reviewer item 4.2 (the model half; the harness half needs a second harness and
is out of scope here). The variance decomposition established that the model
explains far more of the behavioural variance than the mission does. That raises
the question this module answers: is the timing or structural separation of an
LLM agent from scripted automation a property of agents in general, or has the
classifier fit the particular models the corpus happens to contain?

The test holds the negative class fixed and holds out the positive class one
model at a time. For each model M with enough sessions:

  * train the same L2 logistic classifier on {AI from every model except M}
    against the scripted arm, standardising on the training rows only;
  * score the held-out {AI from M} and the scripted arm, and report the AUC.

Because M's sessions never entered training, a high AUC says the boundary
learned on other models still ranks M's agent above scripted automation, i.e.
the signal transfers. A drop to chance says the classifier had learned M's
particular quirks. The spread of the per-model AUCs, and the worst of them, is
the generalisation result.

One honesty note travels with every number. The scripted negative arm is shared
between train and test, so the AUC is an out-of-sample estimate for the positive
(model) class only, which is the class the question is about; the negative class
is a single fixed population of scripted automation, not something we claim to
generalise over. The reused primitives (standardisation on the train fold, the
deterministic logistic fit, the Mann-Whitney AUC, the per-class bootstrap) are
the ones the published agency classifier uses, imported rather than reimplemented
so the two cannot drift.

Pure functions, no I/O.
"""
from __future__ import annotations

from typing import Any, Mapping, Sequence

import numpy as np

from analyzer.pbq1_agency_classifier import (
    DEFAULT_BAND,
    DEFAULT_BOOTSTRAP,
    _auc,
    _bootstrap_auc_ci,
    _decision_scores,
    _fit_logistic,
    _standardise,
    build_matrix,
)
from analyzer.permutation import DEFAULT_SEED

# A held-out model needs at least this many complete rows to be worth testing,
# and the training side needs at least this many, or the fit is noise.
MIN_HELD_OUT = 10
MIN_TRAIN_AI = 20


def _fit_and_score(x_tr: np.ndarray, y_tr: np.ndarray, x_te: np.ndarray) -> np.ndarray:
    """Standardise on the training rows, fit, and score the test rows."""
    mu, sd = _standardise(x_tr)
    w = _fit_logistic((x_tr - mu) / sd, y_tr)
    return _decision_scores(w, (x_te - mu) / sd)


def _summarise(tested: list[dict]) -> dict[str, Any]:
    aucs = [r["held_out_auc"] for r in tested if r.get("held_out_auc") is not None]
    if not aucs:
        return {"n_models_tested": 0}
    ordered = sorted(aucs)
    mid = len(ordered) // 2
    median = ordered[mid] if len(ordered) % 2 else (ordered[mid - 1] + ordered[mid]) / 2.0
    # The worst model's own lower CI bound, the most conservative reading.
    worst = min(tested, key=lambda r: (r.get("held_out_auc") if r.get("held_out_auc")
                                       is not None else 2.0))
    worst_lo = (worst.get("auc_ci") or {}).get("lo")
    return {
        "n_models_tested": len(aucs),
        "mean_held_out_auc": round(sum(aucs) / len(aucs), 4),
        "median_held_out_auc": round(median, 4),
        "min_held_out_auc": round(min(aucs), 4),
        "max_held_out_auc": round(max(aucs), 4),
        "worst_model": worst["model"],
        "worst_model_ci_lo": worst_lo,
    }


def _verdict(summary: dict[str, Any]) -> dict[str, Any]:
    """Read the spread of held-out AUCs as generalisation, honestly.

    The load-bearing number is the worst model's lower confidence bound, not the
    mean: a mean held high by the easy models hides a model the boundary misses.
    """
    n = summary.get("n_models_tested", 0)
    if n < 2:
        return {"state": "insufficient", "generalises": None,
                "reading": "Fewer than two models had enough held-out sessions to "
                           "test, so leave-one-model-out cannot be read here."}
    lo = summary.get("worst_model_ci_lo")
    worst = summary.get("min_held_out_auc")
    if lo is not None and lo > 0.6:
        return {"state": "generalises", "generalises": True,
                "reading": f"The separation transfers to an unseen model. Across "
                           f"{n} held-out models the worst held-out AUC is {worst} "
                           f"(model {summary['worst_model']}), and even its 95% "
                           f"lower bound {lo} clears chance, so a boundary trained "
                           f"without a model still ranks that model's agent above "
                           f"scripted automation. The signal is not the particular "
                           f"models in the corpus."}
    if worst is not None and worst <= 0.55:
        return {"state": "model_specific", "generalises": False,
                "reading": f"The separation does not transfer to at least one model: "
                           f"the worst held-out AUC is {worst} (model "
                           f"{summary['worst_model']}), at or below chance, so the "
                           f"classifier had partly fit the models it trained on. The "
                           f"detector carries a model-specific component."}
    return {"state": "partial", "generalises": None,
            "reading": f"The separation transfers unevenly: held-out AUC ranges "
                       f"{worst} to {summary.get('max_held_out_auc')} across {n} "
                       f"models, and the worst model's lower bound "
                       f"({summary.get('worst_model_ci_lo')}) does not clearly clear "
                       f"chance, so part of the signal generalises and part is "
                       f"model-specific. A larger per-model arm would resolve it."}


def leave_one_model_out(
    ai_by_model: Mapping[str, dict],
    scripted: dict,
    features: Sequence[str],
    *,
    band: tuple[int, int] | None = DEFAULT_BAND,
    bootstrap: int = DEFAULT_BOOTSTRAP,
    seed: int = DEFAULT_SEED,
) -> dict[str, Any]:
    """Run leave-one-model-out for one feature set."""
    x_sc = build_matrix(scripted, features, band)
    per_model: dict[str, np.ndarray] = {}
    for model, arm in ai_by_model.items():
        matrix = build_matrix(arm, features, band)
        if len(matrix):
            per_model[model] = matrix
    total_ai = sum(len(m) for m in per_model.values())

    if len(x_sc) < 10 or total_ai < MIN_TRAIN_AI or len(per_model) < 2:
        return {
            "available": False,
            "reason": f"insufficient data (scripted {len(x_sc)}, ai {total_ai}, "
                      f"models {len(per_model)})",
            "features": list(features),
            "n_scripted": len(x_sc),
            "n_models": len(per_model),
        }

    rows: list[dict] = []
    for held in sorted(per_model):
        x_te_ai = per_model[held]
        others = [m for k, m in per_model.items() if k != held]
        x_tr_ai = np.vstack(others) if others else np.empty((0, len(features)))
        row: dict[str, Any] = {
            "model": held,
            "n_held_out": int(len(x_te_ai)),
            "n_train_ai": int(len(x_tr_ai)),
            "n_scripted": int(len(x_sc)),
        }
        if len(x_te_ai) < MIN_HELD_OUT or len(x_tr_ai) < MIN_TRAIN_AI:
            row["tested"] = False
            row["reason"] = "too few held-out or training rows"
            row["held_out_auc"] = None
            rows.append(row)
            continue
        x_tr = np.vstack([x_tr_ai, x_sc])
        y_tr = np.concatenate([np.ones(len(x_tr_ai)), np.zeros(len(x_sc))])
        x_te = np.vstack([x_te_ai, x_sc])
        y_te = np.concatenate([np.ones(len(x_te_ai)), np.zeros(len(x_sc))])
        scores = _fit_and_score(x_tr, y_tr, x_te)
        auc = _auc(scores, y_te)
        row["tested"] = True
        row["held_out_auc"] = round(auc, 4) if auc is not None else None
        row["auc_ci"] = _bootstrap_auc_ci(scores, y_te, bootstrap, seed)
        rows.append(row)

    tested = [r for r in rows if r.get("tested") and r.get("held_out_auc") is not None]
    summary = _summarise(tested)
    return {
        "available": True,
        "features": list(features),
        "band": list(band) if band else None,
        "n_scripted": int(len(x_sc)),
        "n_models_present": len(per_model),
        "per_model": rows,
        "summary": summary,
        "verdict": _verdict(summary),
    }
