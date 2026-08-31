#!/usr/bin/env python3
"""Generate the single committed source for every published figure.

Every drift this project has had in its published numbers came from the same
place: a figure was read off an artifact once and typed into prose, and the
artifact moved. The README claimed FN 0.0% and kappa 1.0 against a report
saying 6.45% and 0.9168. `docs/phase1_findings.md` quoted an optimal threshold
of 33.0 that had since become 45.0, and n=1 real human session when the corpus
held 2.

Both artifacts are gitignored (`data/*.json`) and live on one host, so there
was nothing in the repository to check prose against. This writes
`docs/results/RESULTS.md`, which is tracked, dated, and stamped with the commit
that produced it. `tests/test_published_figures.py` then asserts that every
number quoted in the README and in the paper appears here, so prose can only
drift by turning the gate red.

    python scripts/emit_results_block.py            # write docs/results/RESULTS.md
    python scripts/emit_results_block.py --check    # exit 1 if it would change

Run it on the host that holds the artifacts, commit the result.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

DATA_DIR = REPO_ROOT / "data"
OUTPUT = REPO_ROOT / "docs" / "results" / "RESULTS.md"

CALIBRATION = DATA_DIR / "calibration_report.json"
PBQ2 = DATA_DIR / "pbq2_kpi_report.json"
ATTRIBUTION = DATA_DIR / "attribution_report.json"
LATENCY = DATA_DIR / "pbq1_latency_report.json"
EVASION = DATA_DIR / "pbq4_evasion_report.json"
VARIANCE = DATA_DIR / "pbq1_variance_report.json"
DISCRIMINATION = DATA_DIR / "pbq1_discrimination_report.json"
H2_SCRIPTED = DATA_DIR / "pbq1_h2_report.json"
H2_INPUTS = DATA_DIR / "pbq1_h2_inputs.json"
AGENCY = DATA_DIR / "pbq1_agency_report.json"
LADDER = DATA_DIR / "pbq1_h2_ladder_report.json"
LOMO = DATA_DIR / "pbq1_lomo_report.json"
HARNESS_B = DATA_DIR / "pbq1_harness_b_report.json"
HARNESS_B_HONEYPOT = DATA_DIR / "pbq1_harness_b_honeypot_report.json"
TIMING_MISSINGNESS = DATA_DIR / "pbq1_timing_missingness_report.json"
NULL_PLANNER = DATA_DIR / "pbq1_null_planner_report.json"
MM_NULL_PLANNER = DATA_DIR / "pbq1_null_planner_mm_report.json"
OPEN_VOCAB = DATA_DIR / "pbq1_open_vocab_report.json"
EVASION_LADDER = DATA_DIR / "evasion_report.json"
ADV_STUDY = DATA_DIR / "adversarial_study" / "report.json"
H1_BASELINE = DATA_DIR / "pbq1_h1_baseline_report.json"
POWER = DATA_DIR / "pbq_power_report.json"
RAG_RETRIEVAL = DATA_DIR / "rag_retrieval_report.json"


def _load(path: Path) -> dict | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def _sha256(path: Path) -> str:
    if not path.exists():
        return "absent"
    return hashlib.sha256(path.read_bytes()).hexdigest()[:16]


def _fmt(value, digits: int = 4) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}".rstrip("0").rstrip(".")
    return str(value)


def _pct(value) -> str:
    return "n/a" if value is None else f"{value}%"


def _side(value, reference) -> str:
    """"below" / "above" / "at", read from a comparison, never asserted.

    The direction words in generated prose ("falls to", "sits below", "on the
    wrong side of chance") are the RECH-PLAN-005 hazard: hardcode one and it
    publishes a falsehood the day the artifact regenerates to the other sign.
    Every such word in this file routes through here or an inline comparison.
    """
    if value is None or reference is None:
        return "beside"
    if value < reference:
        return "below"
    if value > reference:
        return "above"
    return "at"


def _model_families(model_ids: list[str]) -> list[str]:
    """The distinct model families in a list of provider slugs, order-preserving.

    'meta-llama/llama-3.1-8b-instruct' -> Llama, 'openai/gpt-4o-mini' -> GPT.
    Reads the family from the id so a changed model mix cannot strand a
    hardcoded name list (this list once said "7 families" for 7 ids that are 5).
    """
    seen: dict[str, None] = {}
    for mid in model_ids:
        name = mid.split("/")[-1]
        token = re.match(r"[a-zA-Z]+", name)
        fam = (token.group(0) if token else name).lower()
        label = "GPT" if fam == "gpt" else fam.capitalize()
        seen.setdefault(label, None)
    return list(seen)


def _model_size_range(model_ids: list[str]) -> str:
    """"7B to 72B" derived from the parameter counts embedded in the slugs, or ""."""
    sizes = []
    for mid in model_ids:
        for m in re.finditer(r"(\d+(?:\.\d+)?)b\b", mid.lower()):
            sizes.append(float(m.group(1)))
    if not sizes:
        return ""
    lo, hi = min(sizes), max(sizes)
    fmt = lambda x: (f"{x:g}")
    return f"{fmt(lo)}B" if lo == hi else f"{fmt(lo)}B to {fmt(hi)}B"


def _english_join(items: list[str]) -> str:
    """"a, b and c"."""
    items = list(items)
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


def _yesno(value) -> str:
    """A boolean rendered the way scripts/emit_paper_macros.py renders it.

    The two generators must agree on more than the numbers: a reader comparing
    a macro against this file should not have to translate `True` into `yes`.
    """
    if value is None:
        return "n/a"
    return "yes" if value else "no"


def _commit() -> str:
    try:
        from defensestack.build_info import build_summary

        return build_summary()
    except Exception:
        return "unknown"


def _resolution_pct(n: int | None) -> float | None:
    """Finest rate a corpus of `n` labelled items can express.

    A target below this is not failed, it is unmeasurable: with 31 labelled
    true positives the smallest non-zero FN rate is 1/31 = 3.23%, so `FN < 1%`
    cannot be evaluated at all, in either direction.
    """
    if not n:
        return None
    return round(100.0 / n, 2)


def _pbq1_block(cal: dict | None) -> list[str]:
    if not cal:
        return ["_`data/calibration_report.json` absent on this host: PBQ1 figures not emitted._"]
    roc = cal.get("composite_heuristic_roc", {}) or {}
    meta = cal.get("meta", {}) or {}
    ci = roc.get("auc_ci95", {}) or {}
    active = roc.get("confusion_matrix_at_active", {}) or {}
    optimal = roc.get("optimal_threshold", {}) or {}
    miss = roc.get("missingness_baseline", {}) or {}
    negatives = roc.get("negatives", {}) or {}
    parity = roc.get("feature_parity", {}) or {}
    shared = roc.get("shared_feature_roc", {}) or {}
    shared_real = roc.get("shared_feature_roc_real_negatives", {}) or {}
    intervals = roc.get("operating_point_intervals", {}) or {}

    lines = [
        "## PBQ1 — agent versus other attack traffic",
        "",
        f"Calibration mode: **{cal.get('calibration_mode', 'unknown')}**. "
        f"Promotion eligible: **{meta.get('promotion_eligible')}**.",
        "",
        "| Figure | Value |",
        "|---|---|",
        f"| Samples | {meta.get('sample_count')} ({meta.get('ai_sessions')} AI, "
        f"{meta.get('human_sessions')} human) |",
        f"| Real human sessions | **{negatives.get('real', meta.get('human_real_sessions'))}** |",
        f"| Synthetic negatives | {negatives.get('synthetic', meta.get('human_synthetic_sessions'))} |",
        f"| Minimum required for an operating point | {meta.get('min_samples_required')} |",
        f"| Composite AUC | {_fmt(roc.get('auc'))} "
        f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] |",
        f"| AUC, real negatives only (n={negatives.get('real')}, no interval) "
        f"| {_fmt(roc.get('auc_real_negatives_only'))} |",
        f"| **Missingness baseline AUC** | **{_fmt(miss.get('auc'))}** |",
        f"| Shared-feature AUC | {_fmt(shared.get('auc'))} over "
        f"{shared.get('feature_count')} features |",
        f"| Shared-feature AUC, real negatives (n={negatives.get('real')}, no interval) "
        f"| {_fmt(shared_real.get('auc'))} |",
        f"| Features observed on both classes | {len(parity.get('shared_features') or [])} |",
        f"| Research-calibration reference threshold | **{active.get('threshold')}** "
        f"(TP {active.get('TP')}, FP {active.get('FP')}, TN {active.get('TN')}, "
        f"FN {active.get('FN')}) |",
        f"| Optimal threshold (not promoted) | {optimal.get('threshold')} "
        f"(TPR {_fmt(optimal.get('tpr_at_threshold'))}, "
        f"FPR {_fmt(optimal.get('fpr_at_threshold'))}) |",
    ]
    # Derive the operating-point intervals from the active confusion matrix
    # rather than trusting the stored `operating_point_intervals` field.
    # Until 2026-08-07 that field was computed at the OPTIMAL threshold and
    # published here as "at active", understating the shipped false-positive
    # rate 5x (1/22 instead of 5/22). Calibration now writes it correctly, but
    # recomputing from the matrix printed two rows above means a stale or
    # wrong artifact can no longer put a wrong number into the paper.
    tpr, fpr = {}, {}
    if all(k in active for k in ("TP", "FN", "FP", "TN")):
        try:
            from analyzer.score_calibration import _clopper_pearson_interval

            tpr = _clopper_pearson_interval(active["TP"], active["TP"] + active["FN"])
            fpr = _clopper_pearson_interval(active["FP"], active["FP"] + active["TN"])
        except Exception:
            tpr, fpr = {}, {}
    if not tpr:
        tpr = (intervals.get("tpr_exact") or intervals.get("tpr") or {})
        fpr = (intervals.get("fpr_exact") or intervals.get("fpr") or {})
    if tpr:
        lines.append(
            f"| TPR at reference | {_fmt(tpr.get('point'))} "
            f"[{_fmt(tpr.get('lo'))}, {_fmt(tpr.get('hi'))}] n={tpr.get('n')} |"
        )
    if fpr:
        lines.append(
            f"| FPR at reference | {_fmt(fpr.get('point'))} "
            f"[{_fmt(fpr.get('lo'))}, {_fmt(fpr.get('hi'))}] n={fpr.get('n')} |"
        )
    lines += ["", "> " + str(meta.get("note") or roc.get("note") or ""), ""]
    _n_real = negatives.get("real")
    _humans_word = ("both humans" if _n_real == 2
                    else f"all {_n_real} humans" if _n_real
                    else "the humans")
    lines += [
        f"The two real-negative AUCs above rest on n = {_n_real} "
        "human sessions and carry no bootstrap interval, so their trailing digits "
        f"are nominal: read them as {_humans_word} ranking below the agent mass at this "
        "cut, not as a resolved area.",
        "",
    ]
    if miss.get("auc") is not None and roc.get("auc") is not None:
        lines += [
            "Read the composite AUC against the missingness baseline, not against 0.5. "
            "Both areas are computed on the same synthetic-and-human negative class, "
            "so neither is publishable on its own, but their difference is a valid "
            "relative statement because the negative class cancels. The baseline "
            "classifier reads no feature value at all, only which keys exist in the "
            f"record, and it scores {_fmt(miss.get('auc'))}. The gap to the composite "
            "is what feature values add over mere key presence, and it does not "
            "depend on that negative class being realistic.",
            "",
        ]
    lines += [
        "The row above is the research calibration against a synthetic and human "
        "negative class, whose promotion is blocked until the human tier reaches "
        "the minimum sample count, so its false-positive rate is against that "
        "class and not against the traffic a detector meets. The deployed cut is "
        "set separately, by the operating point calibrated against commodity "
        "attack traffic in the deployment operating-point section below. The two "
        "are different measurements against different negative classes, even where "
        "they share a threshold value.",
        "",
    ]
    return lines


def _calibration_detail_block(cal: dict | None) -> list[str]:
    """Calibration figures the PBQ1 block above computes but never printed.

    Four of them change how the headline AUC reads. AUPRC under a 78:1
    imbalance is meaningless without its no-skill baseline, and only the
    class-flipped pair says anything about the rare class. The F-beta rows are
    the cost-explicit operating points. The confusion matrix at three cuts
    shows what the threshold choice actually costs. Feature parity says how
    much of the score is instrumentation asymmetry rather than behaviour.

    The shared-feature AUCs are deliberately not re-tabled here: the PBQ1 block
    above already prints both, and a second copy is a second thing to drift.
    """
    if not cal:
        return ["_`data/calibration_report.json` absent on this host: "
                "calibration detail not emitted._", ""]

    roc = cal.get("composite_heuristic_roc") or {}
    pr_ai = roc.get("precision_recall") or {}
    pr_human = roc.get("precision_recall_human_positive") or {}
    fbeta = roc.get("fbeta_operating_points") or []
    active = roc.get("confusion_matrix_at_active") or {}
    optimal_cm = roc.get("confusion_matrix_at_optimal") or {}
    optimal = roc.get("optimal_threshold") or {}
    parity = roc.get("feature_parity") or {}
    pairs = cal.get("redundant_pairs_above_085") or []

    # The legacy cut carries its threshold in the key name and nowhere else.
    legacy_key = next(
        (k for k in roc if k.startswith("current_threshold_")), None
    )
    legacy_cm = roc.get(legacy_key) or {} if legacy_key else {}
    legacy_threshold = legacy_key.rsplit("_", 1)[-1] if legacy_key else None

    lines = [
        "## PBQ1 calibration: precision, cost-weighted cuts and feature parity",
        "",
        "<!-- results:begin -->",
        "",
        "The same calibration run as the section above, reporting the parts of "
        "it that change how the headline AUC reads.",
        "",
    ]

    if pr_ai or pr_human:
        lines += [
            "### Precision-recall, both class assignments",
            "",
            "| Positive class | AUPRC | No-skill baseline | Lift | n pos / n neg |",
            "|---|---|---|---|---|",
            f"| Agent | {_fmt(pr_ai.get('auprc'))} | "
            f"{_fmt(pr_ai.get('no_skill_baseline'))} | {_fmt(pr_ai.get('lift'))} | "
            f"{pr_ai.get('n_pos')} / {pr_ai.get('n_neg')} |",
            f"| Human | {_fmt(pr_human.get('auprc'))} | "
            f"{_fmt(pr_human.get('no_skill_baseline'))} | "
            f"{_fmt(pr_human.get('lift'))} | "
            f"{pr_human.get('n_pos')} / {pr_human.get('n_neg')} |",
            "",
            "With the agent as the positive class the corpus is "
            f"{pr_ai.get('n_pos')} against {pr_ai.get('n_neg')}, so a classifier "
            "that always answers `agent` already reaches AUPRC "
            f"{_fmt(pr_ai.get('no_skill_baseline'))} and the measured value buys "
            f"{_fmt(pr_ai.get('lift'))} over it. Flipping the assignment puts the "
            "rare class in the positive role, where the no-skill baseline is "
            f"{_fmt(pr_human.get('no_skill_baseline'))} and the measured "
            f"{_fmt(pr_human.get('auprc'))} is a lift of "
            f"{_fmt(pr_human.get('lift'))}. Only the second row carries "
            "information about the negative class.",
            "",
        ]

    if fbeta:
        lines += [
            "### Cost-explicit operating points",
            "",
            "| Beta | Threshold | F-beta | Precision | Recall |",
            "|---|---|---|---|---|",
        ]
        for row in fbeta:
            lines.append(
                f"| {_fmt(row.get('beta'))} | {_fmt(row.get('threshold'))} | "
                f"{_fmt(row.get('fbeta'))} | {_fmt(row.get('precision'))} | "
                f"{_fmt(row.get('recall'))} |"
            )
        lines += [
            "",
            "Beta prices a missed agent against a false alarm: below 1 a false "
            "positive costs more, above 1 a miss costs more. The threshold the "
            "three rows select is the cut each cost model implies, and none of "
            "them is the deployed cut, which is calibrated against a different "
            "negative class in the operating-point section below.",
            "",
        ]

    if active or optimal_cm or legacy_cm:
        lines += [
            "### The confusion matrix at three cuts",
            "",
            "| Cut | Threshold | TP | FP | TN | FN |",
            "|---|---|---|---|---|---|",
        ]
        for label, threshold, matrix in (
            ("Research reference (active)", active.get("threshold"), active),
            ("ROC optimal (not promoted)", optimal.get("threshold"), optimal_cm),
            ("Legacy", legacy_threshold, legacy_cm),
        ):
            if not matrix:
                continue
            lines.append(
                f"| {label} | {_fmt(threshold)} | {matrix.get('TP')} | "
                f"{matrix.get('FP')} | {matrix.get('TN')} | {matrix.get('FN')} |"
            )
        lines += [
            "",
            "The legacy cut is what the score ran at before the ROC work: it "
            f"costs {legacy_cm.get('FN')} missed agents to remove "
            f"{active.get('FP')} false positives out of "
            f"{(active.get('FP') or 0) + (active.get('TN') or 0)} negatives. "
            "That trade is what the three-cut table exists to make visible.",
            "",
        ]

    shared = parity.get("shared_features") or []
    ai_only = parity.get("ai_only_features") or []
    human_only = parity.get("human_only_features") or []
    never = parity.get("never_observed_features") or []
    if shared or ai_only or human_only or never:
        lines += [
            "### Feature parity between the classes",
            "",
            "| Observed on | Features |",
            "|---|---|",
            f"| Both classes | {len(shared)} |",
            f"| Agent only | {len(ai_only)} |",
            f"| Human only | {len(human_only)} |",
            f"| Neither class | {len(never)} |",
            "",
        ]
        if ai_only:
            lines += [
                "The agent-only features are "
                + ", ".join(f"`{f}`" for f in ai_only)
                + ". The rubric awards points for a feature being present, so "
                "each of these adds score to the agent arm that the negative "
                "class cannot earn, which is what the missingness baseline "
                "measures.",
                "",
            ]
        if human_only:
            lines += [
                ("The human-only feature is " if len(human_only) == 1
                 else "The human-only features are ")
                + ", ".join(f"`{f}`" for f in human_only)
                + ".",
                "",
            ]
        if never:
            lines += [
                ", ".join(f"`{f}`" for f in never)
                + " is scored for and observed on neither class.",
                "",
            ]

    if pairs:
        perfect = [p for p in pairs if abs(p.get("spearman") or 0) == 1.0]
        lines += [
            "### Redundancy among the scored features",
            "",
            f"{len(pairs)} feature pairs correlate above 0.85 in absolute "
            f"Spearman, and {len(perfect)} of them are at exactly 1.0.",
            "",
        ]
        if perfect:
            lines += [
                "| Feature A | Feature B | Spearman |",
                "|---|---|---|",
            ]
            for p in perfect:
                lines.append(
                    f"| `{p.get('metric_a')}` | `{p.get('metric_b')}` | "
                    f"{_fmt(p.get('spearman'))} |"
                )
            lines += [
                "",
                "A pair at 1.0 is one measurement the rubric counts twice, so "
                "the composite weights it double while the correlation matrix "
                "shows it carries a single degree of freedom.",
                "",
            ]

    lines += ["<!-- results:end -->", ""]
    return lines


def _h1_baseline_block(h1: dict | None) -> list[str]:
    """PBQ1 tier H1: the agent against commodity attack traffic.

    The tier that establishes the apparent H1 separation as protocol rather
    than actor. Two controls are applied in order and each removes a headline:
    the observation window, because several of these estimators are
    length-biased and the commodity arm is built from fewer events, and then
    the attacked protocol, because inside the length band the commodity arm is
    mostly SSH while the agent arm is entirely HTTP against the honeypot. The
    published claim is `conclusion`, never `per_feature` on its own.
    """
    if not h1:
        return ["_`data/pbq1_h1_baseline_report.json` absent on this host: "
                "H1 figures not emitted._", ""]

    corpus = h1.get("corpus") or {}
    by_source = corpus.get("h1_by_source") or {}
    sub = h1.get("subspace") or {}
    band = h1.get("length_matched") or {}
    band_feat = band.get("per_feature") or {}
    proto = h1.get("protocol_matched") or {}
    proto_ci = (proto.get("auc_intervals") or {}).get("lag1_autocorrelation") or {}
    conclusion = h1.get("conclusion") or {}
    events = band.get("band_events") or []
    band_txt = f"{events[0]} to {events[1]}" if len(events) == 2 else "the common"

    lines = [
        "## PBQ1 tier H1: the agent against commodity attack traffic",
        "",
        "<!-- results:begin -->",
        "",
        "The first PBQ1 negative class with n in the hundreds. The positive arm "
        "is production agent sessions; the negative arm is `external_ai_profiles`, "
        "one row per observed source address, with the laboratory's own "
        "containers excluded by range arithmetic. The two pipelines compute "
        f"{sub.get('shared_features')} of the "
        f"{sub.get('matched_channel_features')} matched-channel features on both "
        f"arms, a coverage of {_fmt(sub.get('coverage'))}, so every figure below "
        "is a separation measured on that fraction of the behavioural surface.",
        "",
        "| Corpus | Rows |",
        "|---|---|",
        f"| Agent sessions scanned | {corpus.get('ai_rows_scanned')} |",
        f"| Commodity profiles scanned (snapshot {(h1.get('_provenance') or {}).get('pulled')}) "
        f"| {corpus.get('h1_rows_scanned')} |",
        f"| Commodity profiles, ssh | {by_source.get('ssh')} |",
        f"| Commodity profiles, honeypot | {by_source.get('honeypot')} |",
        "",
        "### Control one: the observation window",
        "",
        f"Both arms restricted to {band_txt} events. Several of these estimators "
        "are length-biased and a commodity profile is built from fewer events "
        "than a session, so a separation that does not survive the band was "
        "reporting how long each arm was observed for, not how it behaved.",
        "",
        "| Feature | AUC unmatched | AUC in band | p unmatched | p in band | "
        "n (agent / commodity) | Survives |",
        "|---|---|---|---|---|---|---|",
    ]
    for name in sorted(band_feat):
        info = band_feat.get(name) or {}
        lines.append(
            f"| `{name}` | {_fmt(info.get('auc_full'))} | "
            f"{_fmt(info.get('auc_band'))} | {_fmt(info.get('p_full'), 5)} | "
            f"{_fmt(info.get('p_band'), 5)} | "
            f"{info.get('n_ai_band')} / {info.get('n_h1_band')} | "
            f"{_yesno(info.get('survives'))} |"
        )
    survivors = band.get("survivors") or []
    full_feat = h1.get("per_feature") or {}
    _cov_pair = {"burstiness", "coefficient_of_variation"} <= set(band_feat)
    _n_indep_band = len(band_feat) - (1 if _cov_pair else 0)
    _bu, _cv = full_feat.get("burstiness") or {}, full_feat.get("coefficient_of_variation") or {}
    lines += [
        "",
        f"Survivors of the window control: {band.get('n_survivors')} of "
        f"{len(band_feat)} scale-free shared features"
        + (" (" + ", ".join(f"`{s}`" for s in survivors) + ")" if survivors else "")
        + ".",
        "",
    ]
    if _cov_pair:
        lines += [
            "`burstiness` and `coefficient_of_variation` are one quantity under two "
            "names: B = (sd - mean)/(sd + mean) is a monotone transform of "
            "CoV = sd/mean, so they are rank-equivalent (Spearman 1.0) and carry no "
            f"independent information. The {len(band_feat)} scale-free features above "
            f"are therefore {_n_indep_band} independent quantities. In the full space "
            f"their marginal AUCs still differ ({_fmt(_bu.get('auc'))} against "
            f"{_fmt(_cv.get('auc'))}) only because burstiness is missing on more "
            f"agent sessions than CoV (n {_bu.get('n_ai')} against {_cv.get('n_ai')}), "
            "a sample artefact and not two behaviours; inside the length band, where "
            "both carry the same sample, both read the identical "
            f"{_fmt((band_feat.get('burstiness') or {}).get('auc_band'))}.",
            "",
        "### Control two: the attacked protocol",
        "",
        "Inside the length band the commodity arm is mostly SSH while the agent "
        "arm is entirely HTTP against the honeypot, so a separation there can be "
        "the protocol rather than the actor. Restricting the commodity arm to "
        "the honeypot, the only surface the agent ever touches, is the second "
        "control. It is small by construction: few honeypot addresses produce "
        "enough events to enter the band.",
        "",
    ]
    if proto_ci:
        _verb = {"below": "falls", "above": "rises", "at": "holds",
                 "beside": "moves"}[_side(proto_ci.get("point"),
                                          proto_ci.get("unrestricted_auc"))]
        lines += [
            f"`lag1_autocorrelation` {_verb} from AUC "
            f"{_fmt(proto_ci.get('unrestricted_auc'))} against the ssh-heavy arm "
            f"to {_fmt(proto_ci.get('point'))} against the honeypot arm, "
            f"95% bootstrap CI [{_fmt(proto_ci.get('lo'))}, "
            f"{_fmt(proto_ci.get('hi'))}] over {proto_ci.get('iterations')} "
            f"iterations, n {proto_ci.get('n_ai')} agent against "
            f"{proto_ci.get('n_h1')} commodity. The interval excludes the "
            f"unrestricted value: {_yesno(proto_ci.get('unrestricted_excluded'))}. "
            "That exclusion is what makes this a refutation rather than a null: "
            "the small arm is not merely failing to reach significance, it is "
            "ruling the larger measurement out.",
            "",
        ]
    lines += [
        f"Conclusion: **{conclusion.get('status')}**. Controls applied: "
        + ", ".join(conclusion.get("controls_applied") or [])
        + f". Features surviving both: {len(conclusion.get('survives_all_controls') or [])}.",
        "",
        "> The tier bounds H1 only. Commodity attack traffic is not a human "
        "pentester and is not a scripted arm built to imitate the agent, which "
        "is the comparison the H2 section below runs.",
        "",
        "<!-- results:end -->",
        "",
    ]
    return lines


def _power_block(power: dict | None) -> list[str]:
    """What the corpus can resolve, as opposed to what it measured.

    No figure here is a measurement of agent or human behaviour: each one is a
    required sample size or an interval width. Since RECH-PLAN-004 #12 the
    behaviour space separates (the modelled agent sits above the human at the
    matched-channel sign), so power rises with the human sample; PBQ1 still does
    not rest on the human tier, which is why the human corpus is a documented data
    gap rather than a lever the analysis judges useless. The direction of the
    power claim below is read from the computed separates-flag, never asserted, so
    a re-estimated arm cannot strand a stale sentence here (RECH-PLAN-005).
    """
    if not power:
        return ["_`data/pbq_power_report.json` absent on this host: "
                "power figures not emitted._", ""]

    prov = power.get("separation_power_provenance_space") or {}
    behav = power.get("separation_power_behaviour_space") or {}
    fp = power.get("human_fp_rate_at_operating_point") or {}
    needed = fp.get("humans_needed_to_bound_fp_rate") or {}
    kappa = power.get("pbq2_kappa_precision") or {}
    headline = power.get("headline") or {}

    _behav_by_sd = behav.get("by_human_sd") or {}
    _behav_reqs = [
        (str(k).split("_")[-1], (_behav_by_sd.get(k) or {}).get("required_n"))
        for k in sorted(_behav_by_sd, key=lambda k: int(str(k).split("_")[-1]))
    ]
    behav_req_txt = ", ".join(
        f"{n} at human SD {sd}" for sd, n in _behav_reqs if n is not None
    ) or "the sizes on the grid"

    def endpoints(space: dict) -> list[tuple[str, dict, dict, dict]]:
        rows = []
        by_sd = space.get("by_human_sd") or {}
        for key in sorted(by_sd, key=lambda k: int(str(k).split("_")[-1])):
            block = by_sd.get(key) or {}
            curve = block.get("curve") or []
            if not curve:
                continue
            rows.append((str(key).split("_")[-1], block, curve[0], curve[-1]))
        return rows

    lines = [
        "## What this corpus can resolve",
        "",
        "<!-- results:begin -->",
        "",
        f"A Monte Carlo power analysis over {power.get('trials')} trials per "
        "point. Every figure in this section is a required sample size or an "
        "interval width, not a measurement of behaviour.",
        "",
        "### Separation power against human sample size",
        "",
        "| Space | Human SD | Power at smallest n | Power at largest n | "
        "n for power 0.8 |",
        "|---|---|---|---|---|",
    ]
    for label, space in (("Provenance", prov), ("Behaviour", behav)):
        for sd, block, first, last in endpoints(space):
            required = block.get("required_n")
            lines.append(
                f"| {label} | {sd} | {_fmt(first.get('power'))} "
                f"(n = {first.get('n_human')}) | {_fmt(last.get('power'))} "
                f"(n = {last.get('n_human')}) | "
                f"{required if required is not None else 'never reached'} |"
            )
    # The direction of the power claim is branched on the computed separates-flag,
    # never asserted, so a re-estimated behaviour arm cannot leave a "separates: no"
    # verdict sitting next to a "power rises with n" sentence (RECH-PLAN-005).
    separates = bool(headline.get("behaviour_space_separates"))
    prov_sentence = (
        f"Provenance space is the full lab score, which carries the harness-only "
        f"instrumentation terms; its agent arm is {prov.get('ai_source')}. Behaviour "
        f"space is the same score with those terms removed and the agent arm modelled "
        f"as {behav.get('ai_model')} against a human mean of "
        f"{_fmt(behav.get('human_mean'))}."
    )
    if separates:
        behav_para = (
            " The modelled agent sits above the human, the sign the matched behaviour "
            "channel reports above. Behaviour space separates: **yes**, and power rises "
            f"with n: a larger human sample confirms the measured separation "
            f"({behav_req_txt}) rather than dissolving it. An earlier inherited estimate "
            "placed the agent below the human and made recruitment look useless; that "
            "estimate contradicted the matched-channel measurement in this same document "
            "and is corrected here. The correction repairs the argument, not the "
            "decision: PBQ1 is settled by the commodity and scripted tiers with no human "
            "arm, the behaviour-space separation is not confirmed at the two humans on "
            "hand, and no published figure rests on the human tier. The human corpus is a "
            "documented data gap a larger sample would resolve, not a lever the analysis "
            "judges useless."
        )
    else:
        behav_para = (
            " On this estimate the modelled agent does not sit above the human, so "
            "behaviour space separates: **no**, and power does not reach usable levels at "
            "the human sample sizes simulated; the tier cannot confirm a behaviour-space "
            "separation on the current estimate. The decision is unchanged: PBQ1 is "
            "settled by the commodity and scripted tiers with no human arm, and no "
            "published figure rests on the human tier. The human corpus is a documented "
            "data gap, not a lever the analysis judges useless."
        )
    lines += ["", prov_sentence + behav_para, ""]

    if needed:
        lines += [
            "### Humans needed to bound the false-positive rate",
            "",
            "| Interval halfwidth | p = 0.1 | p = 0.25 | p = 0.5 |",
            "|---|---|---|---|",
        ]
        for key in sorted(needed, key=lambda k: -float(str(k).split("_")[-1])):
            row = needed.get(key) or {}
            width = str(key).split("_")[-1]
            lines.append(
                f"| {width} | {row.get('p_0.1')} | {row.get('p_0.25')} | "
                f"{row.get('p_0.5')} |"
            )
        lines += [
            "",
            "Read the p = 0.5 column: it is the worst case, since a proportion "
            "near one half is the hardest to bound. Bounding the human "
            "false-positive rate to plus or minus ten points needs "
            f"{(needed.get('halfwidth_0.1') or {}).get('p_0.5')} sessions, which "
            "is the number the human-corpus protocol is sized against.",
            "",
        ]

    across = fp.get("across_thresholds") or []
    if across:
        lines += [
            "### The measured human false-positive rate, by threshold",
            "",
            "| Threshold | Flagged | Rate | Wilson 95% |",
            "|---|---|---|---|",
        ]
        for row in across:
            lines.append(
                f"| {_fmt(row.get('threshold'))} | {row.get('flagged')} / "
                f"{row.get('n_human')} | {_fmt(row.get('fp_rate'))} | "
                f"[{_fmt(row.get('wilson_low'))}, {_fmt(row.get('wilson_high'))}] |"
            )
        lines += [
            "",
            f"Every row rests on n = {across[0].get('n_human')}, so every "
            "interval spans most of the unit line. The table is published to "
            "show that the human false-positive rate is unbounded at the "
            "current corpus size, not to report a rate.",
            "",
        ]

    if kappa:
        at_n = kappa.get("at_current_n") or {}
        required = kappa.get("required_n_for_halfwidth_0.10") or {}
        lines += [
            "### Agreement precision for PBQ2",
            "",
            "| True kappa | Halfwidth at current n | n for halfwidth 0.10 |",
            "|---|---|---|",
        ]
        for key in sorted(at_n):
            block = at_n.get(key) or {}
            true_kappa = str(key).split("_")[-1]
            lines.append(
                f"| {true_kappa} | {_fmt(block.get('ci_halfwidth'))} "
                f"(n = {block.get('n')}) | {required.get(key)} |"
            )
        # This sentence used to say the interval was wider than the distance
        # between the target and chance agreement, and then that the KPI could
        # not be evaluated in either direction. Neither held: the half-width at
        # the 0.7 target is 0.1876, a full width of 0.3752 against a distance of
        # 0.7, and an observation at the ceiling is not uninformative about low
        # true values. The resolution limit is real but it is about values
        # sitting near the target, so that is what is claimed.
        first = sorted(at_n)[0] if at_n else None
        first_k = str(first).split("_")[-1] if first else None
        first_hw = _fmt(((at_n.get(first) or {}).get("ci_halfwidth"))) if first else None
        if first is not None:
            lines += [
                "",
                f"At the current n = {kappa.get('current_n')} a kappa whose true "
                f"value is {first_k} is measured with a 95% half-width of "
                f"{first_hw}, so a value sitting near {first_k} cannot be placed "
                "on either side of it. That bounds how finely this corpus "
                "resolves agreement near the target. It does not make every "
                "observed kappa uninformative, and the limit that actually "
                "disqualifies the PBQ2 figure is a different one: the reference "
                "is one author's labels, unaudited and unadjudicated.",
                "",
            ]

    lines += ["<!-- results:end -->", ""]
    return lines


def _rag_retrieval_block(rag: dict | None) -> list[str]:
    """Retrieval quality for the SOC agent, which had no published metric.

    The repository backlog recorded that no retrieval quality metric existed
    anywhere in the tree, so a claim that the agent is grounded in playbooks
    rested on nothing measurable. This publishes recall at k in two conditions.
    `per_probe` is deliberately not published: its `top_paths` are absolute
    filesystem paths on the production host, rooted at the deploy directory,
    which disclose the server layout and belong in no released file. They are
    not paths from a developer machine, and the difference matters here: a
    rationale that does not match the artifact is one a future reader checks,
    disbelieves, and drops, taking the exclusion with it.
    """
    if not rag:
        return ["_`data/rag_retrieval_report.json` absent on this host: "
                "retrieval figures not emitted._", ""]

    corpus = rag.get("corpus") or {}
    top_k = rag.get("top_k")
    runtime = rag.get("runtime_docs_returned_in_full_corpus")

    lines = [
        "## SOC retrieval quality",
        "",
        "<!-- results:begin -->",
        "",
        f"{rag.get('queries')} canonical probes, each written for one playbook "
        f"and scored as recall at k = {top_k} against it. Two conditions: the "
        "playbook-only index, and the full corpus the triage agent actually "
        "queries, which also holds the agent's own past decisions.",
        "",
        "| Measure | Value |",
        "|---|---|",
        f"| Probes | {rag.get('queries')} |",
        f"| k | {top_k} |",
        f"| Recall at k, playbooks only | {_fmt(rag.get('recall_at_k_playbooks_only'))} |",
        f"| Recall at k, full corpus | {_fmt(rag.get('recall_at_k_full_corpus'))} |",
        f"| Probes returning no playbook | {rag.get('empty_playbook_results')} |",
        f"| Corpus documents | {corpus.get('documents')} |",
        f"| Embeddings enabled | {_yesno(corpus.get('embeddings_enabled'))} |",
        "",
        "The gap between the two conditions is the cost of searching the corpus "
        "the agent writes back into. Opening the index to everything returns "
        f"{runtime} runtime documents inside the top {top_k} across the probe "
        "set, and those slots come out of the playbooks. The playbook-only "
        "figure is the ceiling a source filter would recover.",
        "",
        "<!-- results:end -->",
        "",
    ]
    return lines


OPERATING_POINT_GLOB = "operating_point_report_*.json"


def _latest_operating_point_path() -> Path | None:
    """The dated operating-point report this run publishes, or None.

    Written per day by scripts/calibrate_operating_point.py, so the filename
    carries the date; the latest one on disk is the one published, on the same
    rule as every other figure. Unlike the others it is selected by a glob, so
    the resolved name is recorded in the provenance table: "the latest report on
    the host" is not a citable source, and the reader has to be able to see
    which day's snapshot ten FigOp macros and this section rest on.
    """
    reports = sorted(DATA_DIR.glob(OPERATING_POINT_GLOB))
    return reports[-1] if reports else None


def _latest_operating_point() -> dict | None:
    """The resolved operating-point report loaded, or None when none resolves."""
    path = _latest_operating_point_path()
    return _load(path) if path is not None else None


def _threshold_provenance() -> tuple[str, str]:
    """Which file supplied the deployed threshold, and its digest.

    The threshold is read live through `calibration_source.get_active_threshold`
    rather than from a hashed artifact, so without this row the one figure the
    detector actually runs at is the one figure the file cannot be checked
    against off-host. `read_active_threshold` resolves the state file first and
    the legacy mirror only when the state carries no numeric value, so the row
    names whichever file answered rather than assuming the state file is there.
    """
    try:
        from defensestack import calibration_source as cs

        candidates = ((cs.state_path(), "active_threshold"),
                      (cs.mirror_path(), "ai_score_threshold"))
    except Exception:
        return "threshold source unresolved", "absent"
    for path, key in candidates:
        data = _load(path)
        if not isinstance(data, dict):
            continue
        value = data.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return path.name, f"sha256:{_sha256(path)}"
    return "module default (no threshold persisted)", "n/a"


def _deployment_threshold():
    """The threshold the detector actually runs at, read from the single source
    of truth. The operating-point report stores the value in force when it was
    measured, which predates the promotion; the deployed cut is authoritative."""
    try:
        from defensestack.calibration_source import get_active_threshold

        v = float(get_active_threshold(use_cache=False))
        return int(v) if v.is_integer() else v
    except Exception:
        return None


def _operating_point_block(op: dict | None) -> list[str]:
    """The deployment operating point, calibrated against commodity attack traffic.

    This is the authoritative deployment cut and a different measurement from the
    calibration reference in the PBQ1 block above: the negative class here is real
    commodity attack traffic, and the threshold is the one actually in force. It
    gives the paper's FigOp* macros a tracked counterpart in the source of truth.
    """
    if not op:
        return ["_`data/operating_point_report_*.json` absent on this host: "
                "deployment operating point not emitted._", ""]

    sep = op.get("separation_margin") or {}
    rec = op.get("recommended") or {}
    ometa = op.get("meta") or {}
    fpr = op.get("false_positive_rate") or {}
    fnr = op.get("false_negative_rate") or {}
    per_source = op.get("per_source_optimal") or {}
    temporal = op.get("temporal_stability") or {}
    boot = op.get("bootstrap_optimal_threshold") or {}
    active = _deployment_threshold()

    def rate_pct(node, key, field):
        entry = node.get(str(key)) if isinstance(node, dict) else None
        if not isinstance(entry, dict) or entry.get(field) is None:
            return None
        return round(entry[field] * 100.0, 2)

    def pct_cell(value):
        return f"{_fmt(value)}%" if value is not None else "n/a"

    band_lo = sep.get("neg_max")
    band_hi = sep.get("ai_min")
    early = (temporal.get("early") or {}).get("optimal_threshold")
    late = (temporal.get("late") or {}).get("optimal_threshold")

    lines = [
        "## PBQ1 deployment operating point (commodity attack traffic)",
        "",
        "<!-- results:begin -->",
        "",
        "A separate measurement from the discrimination and H2 sections: the "
        "negative class is real commodity attack traffic (`external_ai_profiles` "
        "ssh and honeypot, lab sources excluded), not the calibration or scripted "
        "negatives. It calibrates the production score cut; it does not answer "
        "PBQ1, which the H1 and H2 tiers settle.",
        "",
        "| Figure | Value |",
        "|---|---|",
        f"| Deployed threshold (active, promoted via the two-tier flow) | **{_fmt(active)}** |",
        f"| ROC-optimal threshold (not promoted) | {_fmt(rec.get('threshold'))} |",
        f"| Empty band [commodity ceiling, agent floor] | [{_fmt(band_lo)}, {_fmt(band_hi)}], "
        f"width {_fmt(sep.get('band_width'))} |",
        f"| Commodity samples / agent samples (snapshot {(ometa.get('generated_at') or '')[:10]}) "
        f"| {ometa.get('n_commodity')} / {ometa.get('n_ai')} |",
        f"| AUC vs commodity (carried by missingness, not behaviour) "
        f"| {_fmt(rec.get('auc_vs_commodity'))} |",
        f"| Commodity FPR at 13 (the previous cut) | {pct_cell(rate_pct(fpr, 13, 'point'))} |",
        f"| Commodity FPR at the deployed cut (Wilson upper) | {pct_cell(rate_pct(fpr, active, 'hi'))} |",
        f"| Agent FNR at the deployed cut (Wilson upper) | {pct_cell(rate_pct(fnr, active, 'hi'))} |",
        "",
        f"The empty band means every threshold from {_fmt(band_lo)} to {_fmt(band_hi)} "
        "gives FPR 0 and TPR 100 on this data: nothing scores between the commodity "
        f"ceiling (max = {_fmt(sep.get('neg_max'))}, p99 also {_fmt(sep.get('neg_p99'))}) "
        f"and the agent floor "
        f"({_fmt(sep.get('ai_min'))}). The deployed cut of {_fmt(active)} sits inside "
        "that band, chosen for margin against future drift rather than the ROC edge "
        f"at {_fmt(rec.get('threshold'))}, which sits on the agent floor with no "
        "agent headroom.",
        "",
        f"Stability: the optimal is {_fmt((per_source.get('ssh') or {}).get('optimal_threshold'))} "
        f"per source (ssh and honeypot); temporally {_fmt(early)} early and {_fmt(late)} late, "
        f"both perfect at {_fmt((per_source.get('H1_combined') or {}).get('optimal_threshold'))}; "
        f"the bootstrap optimal has median {_fmt(boot.get('median'))} and a 2.5th percentile "
        f"of {_fmt(boot.get('lo_p2_5'))}, so it never drops below the agent floor.",
        "",
        f"The commodity count here is a {(ometa.get('generated_at') or '')[:10]} snapshot "
        "of the live `external_ai_profiles` class; the H1 tier below counts the same "
        "class at its own earlier scan, so the two sizes are two instants of one "
        "growing class, not two contradictory measurements.",
        "",
        "> Two caveats. Scripted H2 automation is flagged at this cut too, which is "
        "correct for a deployment cut but means the point separates the agent from "
        "commodity scanners, not from a determined scripted mimic, which is the PBQ1 "
        "matched-channel question rather than a defect of this cut. The negative "
        "class is attack traffic, not human operators, so this is not a "
        "human-referenced operating point.",
        "",
    ]

    fpr_hi = rate_pct(fpr, active, "hi")
    if fpr_hi is not None:
        f = fpr_hi / 100.0
        ppv = lambda p: round(p / (p + (1.0 - p) * f) * 100.0, 1)
        lines += [
            "### Precision at an assumed base rate",
            "",
            "The rates above are base-rate independent; a defender's precision is "
            "not. The same false-positive bound produces fewer true alarms as "
            "multi-step campaigns grow rarer. This works the arithmetic at the "
            "deployed cut, taking the commodity false-positive Wilson upper bound "
            f"({pct_cell(fpr_hi)}) with full recall, across assumed agent "
            "prevalences.",
            "",
            "| Assumed agent prevalence | Precision (PPV) |",
            "|---|---|",
            f"| 1 in 100 | {_fmt(ppv(0.01))}% |",
            f"| 1 in 1000 | {_fmt(ppv(0.001))}% |",
            f"| 1 in 10000 | {_fmt(ppv(0.0001))}% |",
            "",
            "Two things make this an optimistic upper bound rather than an "
            "operational precision. The false-positive rate is measured against "
            "commodity attack traffic only, so it prices the commodity confusion "
            "and not the multi-step-operator confusion this cut cannot separate: "
            "the realistic false-positive population, human pentesters and scripted "
            "mimics, is near-absent from the calibration traffic, so the true rate "
            "is higher and the true precision lower. And every row assumes a "
            "prevalence rather than measuring one.",
            "",
        ]

    lines += ["<!-- results:end -->", ""]
    return lines


def _kappa_caveat(kpi: dict, precision: dict | None) -> list[str]:
    """The paragraph the kappa verdict cell points at.

    Two limits sit on this number and they are different. The first is
    identification: the annotator who scored the agreement is the annotator who
    wrote the labels, so a perfect score measures self-consistency. The second
    is precision, and it is stated where it is true: a kappa near the target
    cannot be placed on either side of it at this corpus size. Neither limit is
    "the target was missed", and neither is "the target was met".
    """
    value = kpi.get("cohen_kappa")
    limit = (kpi.get("targets") or {}).get("kappa_min")
    if value is None or limit is None:
        return []
    at_n = ((precision or {}).get("at_current_n") or {})
    key = f"true_kappa_{limit}"
    halfwidth = (at_n.get(key) or {}).get("ci_halfwidth")
    n = (precision or {}).get("current_n")
    # Direction words are read from value vs limit, never asserted. The corpus
    # gives kappa 1.0 today, but a regenerated report with a lower kappa would
    # leave "above the target" standing against a value below it (RECH-PLAN-005).
    side = ("above" if value > limit else "below" if value < limit else "at")
    lines = [
        "### Agreement",
        "",
        f"Cohen's kappa is {value}, {side} the {limit} target, and the target is "
        "still not established. The reason is not the corpus size. The reference "
        "the agent is scored against is one author's labels, with no second "
        "rater and no adjudication, so the figure measures agreement with that "
        "labeller rather than with an adjudicated ground truth: it measures the "
        "author, not the task. A second independent rater, and the ceiling that "
        "rater's agreement with the first would establish, is what would make "
        "this KPI answerable. This corpus has neither.",
        "",
    ]
    if halfwidth is not None and n is not None:
        lines += [
            "A second and narrower limit sits beside it, and it is worth stating "
            "precisely because it is easy to overstate. Monte Carlo draws at "
            f"n = {n} put a 95% half-width of {halfwidth} on a kappa whose true "
            f"value is {limit}. That is a statement about values sitting on the "
            "target: one of them cannot be told from a value well above or well "
            "below it. It is not a statement that any observed kappa is "
            f"uninformative at this n."
            + (
                f" An observation of {value} carries no disagreement at all, and a "
                f"true kappa near the target does not readily produce that, so the "
                f"corpus does bound the value {side} the target. It bounds a "
                f"quantity the target was not about."
                if value == 1.0 else
                f" The observed {value} sits {side} the target, and the corpus "
                f"bounds a quantity the target was not about."
            ),
            "",
        ]
    return lines


def _kappa_verdict(kpi: dict) -> str:
    """Verdict cell for Cohen's kappa.

    A bare "met" was wrong here, but so is a bare "unmeasurable". The corpus
    does bound kappa above the target: an observation at the ceiling with no
    disagreement at all is not what a true kappa near 0.70 tends to produce at
    this n. What disqualifies the figure is identification, not precision. The
    labels and the comparison come from the same single annotator, so this is
    not agreement between independent raters, which is the quantity the target
    was written about. The Monte Carlo half-width is a separate and narrower
    statement, and it is made where it applies: to a value sitting on the
    target, not to this one.
    """
    value = kpi.get("cohen_kappa")
    limit = (kpi.get("targets") or {}).get("kappa_min")
    if value is None or limit is None:
        return "n/a"
    if not kpi.get("independent_annotators", False):
        return "**not independent** (one labeller, no second rater, no adjudication)"
    return "met" if value >= limit else "**not met**"


def _pbq2_block(kpi: dict | None, kappa_precision: dict | None = None) -> list[str]:
    if not kpi:
        return ["_`data/pbq2_kpi_report.json` absent on this host: PBQ2 figures not emitted._"]
    targets = kpi.get("targets", {}) or {}
    n_tp = kpi.get("total_tp")
    n_fp = kpi.get("total_fp")
    fn_res = _resolution_pct(n_tp)
    fp_res = _resolution_pct(n_fp)

    def verdict(value, limit, resolution, lower_is_better=True):
        if value is None or limit is None:
            return "n/a"
        if resolution is not None and limit < resolution:
            return f"**unmeasurable** (finest expressible rate is {resolution}%)"
        ok = value <= limit if lower_is_better else value >= limit
        return "met" if ok else "**not met**"

    lines = [
        "## PBQ2 — autonomous SOC triage",
        "",
        f"Corpus: {kpi.get('total_alerts')} alerts "
        f"({n_tp} TP, {n_fp} FP, {kpi.get('total_ambiguous')} ambiguous).",
        "",
        "| KPI | Value | Target | Verdict |",
        "|---|---|---|---|",
        f"| FN rate | {_pct(kpi.get('fn_pct'))} ({kpi.get('fn')} of {n_tp}) | "
        f"< {targets.get('fn_pct_max')}% | "
        f"{verdict(kpi.get('fn_pct'), targets.get('fn_pct_max'), fn_res)} |",
        f"| FP rate | {_pct(kpi.get('fp_pct'))} ({kpi.get('fp')} of {n_fp}) | "
        f"< {targets.get('fp_pct_max')}% | "
        f"{verdict(kpi.get('fp_pct'), targets.get('fp_pct_max'), fp_res)} |",
        f"| MTTT | {kpi.get('mttt_s')} s | < {targets.get('mttt_max_s')} s | "
        f"{verdict(kpi.get('mttt_s'), targets.get('mttt_max_s'), None)} |",
        f"| Cohen's kappa | {kpi.get('cohen_kappa')} | > {targets.get('kappa_min')} | "
        f"{_kappa_verdict(kpi)} |",
        "",
        "### Measurement resolution",
        "",
        f"With {n_tp} labelled true positives the finest non-zero FN rate expressible "
        f"is **{fn_res}%**. A target of {targets.get('fn_pct_max')}% therefore cannot be "
        "evaluated on this corpus in either direction: it is not failed, it is "
        "unmeasurable. Reaching it requires at least "
        f"{int(100 / (targets.get('fn_pct_max') or 1))} labelled true positives.",
        "",
    ]

    lines += _kappa_caveat(kpi, kappa_precision)

    paths = kpi.get("by_decision_path") or {}
    if paths:
        lines += [
            "### By decision path",
            "",
            "The research question is whether an LLM plus RAG agent can triage. A figure "
            "pooled over decisions a string match resolved does not answer it.",
            "",
            "| Path | TP | FP | TN | FN | kappa |",
            "|---|---|---|---|---|---|",
        ]
        for name in ("all", "llm", "short_circuit"):
            block = paths.get(name) or {}
            lines.append(
                f"| {name} | {block.get('tp')} | {block.get('fp')} | {block.get('tn')} | "
                f"{block.get('fn')} | {block.get('cohen_kappa')} |"
            )
        lines.append("")

    cov_r, cov_l = kpi.get("retrieval_coverage"), kpi.get("llm_coverage")
    if cov_r is not None or cov_l is not None:
        lines += [
            f"Retrieval ran on {_fmt(cov_r)} of the {kpi.get('matched')} matched "
            f"alerts (the denominator is the matched count, not the "
            f"{kpi.get('committed')} committed), an LLM call on {_fmt(cov_l)}.",
            "",
        ]
    if kpi.get("autonomy_rate") is not None:
        lines += [
            f"Autonomy rate on this corpus: {_fmt(kpi.get('autonomy_rate'))}. "
            "Compare against production, where deferral is measured separately: a "
            "fixture that never defers is not evidence that the agent does not defer.",
            "",
        ]

    lines += [
        "### Stage timing, cost and agreement",
        "",
        "| Measure | Value |",
        "|---|---|",
        f"| MTTT, CTI enrichment | {_fmt(kpi.get('mttt_cti_s'), 3)} s |",
        f"| MTTT, retrieval | {_fmt(kpi.get('mttt_rag_s'), 3)} s |",
        f"| MTTT, LLM call | {_fmt(kpi.get('mttt_llm_s'), 3)} s |",
        f"| Tokens per alert | {_fmt(kpi.get('tokens_per_alert'), 2)} |",
        f"| Matthews correlation | {_fmt(kpi.get('matthews_corrcoef'))} |",
        "",
    ]
    stage_rag, total_mttt = kpi.get("mttt_rag_s"), kpi.get("mttt_s")
    if isinstance(stage_rag, (int, float)) and isinstance(total_mttt, (int, float)) \
            and stage_rag > total_mttt:
        lines += [
            f"The retrieval stage mean ({_fmt(stage_rag, 3)} s) exceeds the "
            f"{_fmt(total_mttt, 2)} s end-to-end mean, so the three stage figures "
            "are means over the alerts that reached each stage and do not "
            "decompose MTTT. An alert that short-circuits pays none of them.",
            "",
        ]
    lines += [
        "Matthews correlation is reported beside kappa because the two answer "
        "different questions on an imbalanced corpus: kappa corrects agreement "
        "for chance, Matthews summarises the confusion matrix itself. On a "
        "corpus with no errors both saturate, which is a statement about the "
        "corpus and not about the agent.",
        "",
    ]

    calib = kpi.get("calibration") or {}
    sel = kpi.get("selective_prediction") or {}
    if calib or sel:
        lines += [
            "### Confidence calibration and selective prediction",
            "",
            "| Measure | Value | n |",
            "|---|---|---|",
            f"| Brier score | {_fmt(calib.get('brier'), 6)} | {calib.get('n')} |",
            f"| Expected calibration error | {_fmt(calib.get('ece'))} | {calib.get('n')} |",
            f"| Area under the risk-coverage curve | {_fmt(sel.get('aurc'))} | {sel.get('n')} |",
            f"| Overall error | {_fmt(sel.get('overall_error'))} | {sel.get('n')} |",
            "",
        ]
        if sel.get("overall_error") == 0:
            lines += [
                "The overall error is 0, so the risk-coverage curve is flat and "
                "the area under it carries no information: selective prediction "
                "cannot be evaluated where there is nothing to abstain from. "
                "The figure is published so that a later corpus with errors in "
                "it has a stated baseline to move from.",
                "",
            ]
        bins = calib.get("reliability_bins") or []
        under = bool(bins) and all(
            (b.get("accuracy") or 0) >= (b.get("confidence") or 0) for b in bins
        )
        if under and calib.get("ece") is not None:
            lines += [
                f"Accuracy is at or above stated confidence in every reliability "
                f"bin, so the calibration error of {_fmt(calib.get('ece'))} is "
                "entirely under-confidence. An over-confident agent and an "
                "under-confident one produce the same ECE, and only the second "
                "is safe to defer on.",
                "",
            ]

    depth = kpi.get("investigation_depth") or {}
    coverage = depth.get("dimension_coverage") or {}
    if coverage:
        lines += [
            "### Investigation depth",
            "",
            f"{len(coverage)} dimensions scored per alert over "
            f"{depth.get('n')} alerts, weighted mean depth "
            f"{_fmt(depth.get('mean_depth'), 2)} (the depth score weights grounding "
            f"and evidence most, so the headline sits {_side(depth.get('mean_depth'), sum(coverage.values()) / len(coverage))} the unweighted column "
            f"mean of {_fmt(sum(coverage.values()) / len(coverage), 2)}).",
            "",
            "| Dimension | Coverage |",
            "|---|---|",
        ]
        for name in sorted(coverage):
            lines.append(f"| `{name}` | {_fmt(coverage.get(name), 6)} |")
        partial = sorted(k for k, v in coverage.items() if (v or 0) < 1.0)
        if partial:
            lines += [
                "",
                "Below 1: " + ", ".join(f"`{k}`" for k in partial)
                + ". The remaining dimensions are satisfied by any "
                "answer that parses the schema, so they measure the output "
                "format rather than the investigation. The one finding in this "
                "table is that a share of decisions cite no evidence and no "
                "playbook, which is the retrieval gap the SOC retrieval section "
                "measures directly.",
                "",
            ]
    note = kpi.get("cohen_kappa_note")
    if note:
        lines += ["> " + str(note), ""]
    return lines


def _attribution_arm(label: str, arm: dict | None) -> list[str]:
    if not arm or not arm.get("available"):
        reason = (arm or {}).get("reason", "not computed")
        return [f"| {label} | unavailable | {reason} |"]
    null = arm.get("null") or {}
    base = arm.get("majority_baseline") or {}
    acc_verdict = (
        "beats the constant classifier"
        if arm.get("beats_majority_on_accuracy")
        else "**loses to the constant classifier**"
    )
    rows = [
        f"| {label} macro-F1 | **{_fmt(arm.get('macro_f1'))}** | "
        f"{arm.get('n_families') or arm.get('n_models')} classes, "
        f"n={arm.get('n_samples')} |",
        f"| {label} accuracy | {_fmt(arm.get('accuracy'))} | {acc_verdict} |",
        f"| {label} majority baseline | macro-F1 {_fmt(base.get('macro_f1'))}, "
        f"accuracy {_fmt(base.get('accuracy'))} | {base.get('strategy', 'n/a')} |",
        f"| {label} shuffled-label null | {_fmt(null.get('macro_f1_mean'))} "
        f"± {_fmt(null.get('macro_f1_sd'))} | {null.get('iterations')} draws, "
        f"p95 {_fmt(null.get('macro_f1_p95'))} |",
        f"| {label} vs shuffled null | macro-F1 above the null mean | "
        f"Monte Carlo p {_fmt(arm.get('macro_f1_p_value'), 5)} (floor 1/{(null.get('iterations') or 200) + 1}) |",
    ]
    if arm.get("coverage") is not None:
        rows.append(
            f"| {label} corpus coverage | {_fmt(arm.get('coverage'))} | "
            f"model ids with support >= {arm.get('min_support')} |"
        )
    return rows


def _normalise_model_id(model_id: str) -> str:
    """Strip the routing prefix and access suffix from a model id.

    `deepseek/deepseek-chat` (through OpenRouter) and `deepseek-chat` (direct)
    are the same weights reached two ways; `openai/gpt-oss-120b:free` carries a
    tier marker that is not part of the model either. Collapsing both leaves the
    model name, which is what an attribution claim is supposed to be about.
    """
    tail = model_id.rsplit("/", 1)[-1]
    return tail.split(":", 1)[0].strip().lower()


def _provider_duplicate_groups(exact: dict | None) -> list[dict]:
    """Model ids that name the SAME model reached through different providers.

    This is the confound check for PBQ3. If the classifier is learning the
    model, two ids for one model should be indistinguishable and the pair should
    collapse. If instead both are learnable, part of what is being attributed is
    the provider or the route, not the model.
    """
    if not exact or not exact.get("available"):
        return []
    per = exact.get("per_family") or {}
    groups: dict[str, list[str]] = {}
    for model_id in per:
        groups.setdefault(_normalise_model_id(model_id), []).append(model_id)
    out = []
    for base, ids in sorted(groups.items()):
        if len(ids) < 2:
            continue
        out.append({
            "base": base,
            "ids": sorted(ids),
            "arms": [
                {
                    "id": mid,
                    "f1": (per.get(mid) or {}).get("f1"),
                    "support": (per.get(mid) or {}).get("support"),
                }
                for mid in sorted(ids)
            ],
        })
    return out


def _pbq3_confound_block(attr: dict | None) -> list[str]:
    """Report whether PBQ3 is attributing the model or the endpoint.

    Two independent signals, both computed from the artifact rather than
    asserted. First, the direction of the family-versus-exact comparison:
    families are a strict coarsening of model ids, so if the family label were
    the true latent variable, collapsing to it should HELP. Second, any pair of
    ids that denote one model behind two providers.
    """
    fam = (attr or {}).get("family") or {}
    exact = (attr or {}).get("exact_model") or {}
    if not fam.get("available") or not exact.get("available"):
        return []

    fam_f1, exact_f1 = fam.get("macro_f1"), exact.get("macro_f1")
    fam_acc, exact_acc = fam.get("accuracy"), exact.get("accuracy")
    dupes = _provider_duplicate_groups(exact)
    coarsening_hurts = (
        fam_f1 is not None and exact_f1 is not None and exact_f1 > fam_f1
    )
    if not coarsening_hurts and not dupes:
        return []

    lines = ["### Is this the model, or the endpoint it was reached through?", ""]

    if coarsening_hurts:
        lines += [
            f"Grouping the {exact.get('n_families')} model ids into "
            f"{fam.get('n_families')} families **lowers** macro-F1 "
            f"({_fmt(exact_f1)} to {_fmt(fam_f1)}) and accuracy "
            f"({_fmt(exact_acc)} to {_fmt(fam_acc)}). Families are a strict "
            "coarsening of model ids, so if the family were the thing being "
            "recognised, collapsing to it could only help. It hurts, which means "
            "distinctions *within* a family carry signal.",
            "",
        ]

    if dupes:
        lines += [
            "Some of those within-family distinctions are the same model reached "
            "through different providers:",
            "",
            "| Model | Id as recorded | F1 | Support |",
            "|---|---|---|---|",
        ]
        for group in dupes:
            for arm in group["arms"]:
                lines.append(
                    f"| `{group['base']}` | `{arm['id']}` | "
                    f"{_fmt(arm['f1'])} | {arm['support']} |"
                )
        lines += [
            "",
            "These rows are one set of weights behind two routes. That they are "
            "separately learnable means part of what the classifier attributes is "
            "the **provider and its serving latency**, not the model.",
            "",
        ]

    lines += [
        "> Stated plainly: the attribution signal is real and far from chance, "
        "but it is not established as *model* attribution. Separating the two "
        "needs the same model served through several providers as a deliberate "
        "arm, which the corpus contains only by accident.",
        "",
    ]
    return lines


def _canonical_confound_reading(exact: dict | None, canonical: dict | None) -> str:
    """Read the canonical-model arm against the exact-model arm.

    The canonical arm folds the same-weights-two-providers duplicates, so it can
    no longer score by telling one model's two endpoints apart. If macro-F1
    holds, the attribution signal is the model; if it drops, part of the
    exact-model score was the provider, which is the PBQ3 confound.
    """
    if not (isinstance(exact, dict) and exact.get("available")
            and isinstance(canonical, dict) and canonical.get("available")):
        return ""
    ex, ca = exact.get("macro_f1"), canonical.get("macro_f1")
    if ex is None or ca is None:
        return ""
    folded = canonical.get("folded_provider_duplicates") or {}
    if not folded:
        return ("The canonical arm folds no duplicates on this corpus, so it "
                "equals the exact-model arm and the provider confound is absent here.")
    pairs = "; ".join(
        f"`{base}` (" + ", ".join(f"`{i}`" for i in ids) + ")"
        for base, ids in sorted(folded.items())
    )
    drop = ex - ca
    if abs(drop) < 0.02:
        verdict = ("macro-F1 barely moves, so the exact-model signal was the "
                   "model, not the endpoint it was served through")
    elif drop > 0:
        verdict = (f"macro-F1 falls {drop:.3f} once the endpoints are folded, so "
                   "part of the exact-model score was telling two providers of one "
                   "model apart rather than the model itself")
    else:
        verdict = (f"macro-F1 rises {-drop:.3f} once the endpoints are folded, so "
                   "splitting one model across two providers had been hurting the "
                   "exact-model arm")
    return (f"Folding the {len(folded)} provider-duplicate group(s) into a "
            f"canonical model is the PBQ3 confound control ({pairs}): {verdict}.")


def _pbq3_block(attr: dict | None) -> list[str]:
    if not attr:
        return ["_`data/attribution_report.json` absent on this host: PBQ3 figures not emitted._", ""]
    lines = [
        "## PBQ3: which model is driving the agent?",
        "",
        "<!-- results:begin -->",
        "",
        "| Measure | Value | Note |",
        "|---|---|---|",
    ]
    lines += _attribution_arm("Family", attr.get("family"))
    lines += _attribution_arm("Exact model", attr.get("exact_model"))
    lines += _attribution_arm("Canonical model", attr.get("canonical_model"))
    reading = _canonical_confound_reading(attr.get("exact_model"), attr.get("canonical_model"))
    if reading:
        lines += ["", reading]
    lines += [
        "",
        "The p-value floor is 1/(draws+1); a report at that floor means no "
        "shuffle reached the observed score, not that the probability is exactly "
        "that number. Read the macro-F1 against the majority baseline and the "
        "null, never on its own: with class supports from 421 down to 4, a "
        "constant prediction already posts a respectable-looking accuracy.",
        "",
        "Accuracy and macro-F1 disagree here, and both are published because of "
        "it. A classifier that spreads its predictions across minority classes "
        "wins on macro-F1 and can still lose on accuracy to a constant "
        "prediction when one class holds a large share of the corpus. Quoting "
        "only the favourable metric is how an attribution claim gets overstated.",
        "",
    ]
    lines += _pbq3_confound_block(attr)
    lines += [
        "<!-- results:end -->",
        "",
    ]
    return lines


def _pbq4_block(ev: dict | None) -> list[str]:
    if not ev:
        return ["_`data/pbq4_evasion_report.json` absent on this host: PBQ4 figures not emitted._", ""]
    lines = [
        "## PBQ4: can an instructed agent evade the detector?",
        "",
        "<!-- results:begin -->",
        "",
        f"Detection is evaluated at the threshold in force when the arms ran "
        f"(**{_fmt(ev.get('threshold'))}**), read from the calibration source at run "
        "time, never at an optimum recomputed from the evasion sessions. The verdict "
        "is compliance-driven and does not depend on the exact cut.",
        "",
        "| Arm | Compliance | Pace (median ms) | Detected | Median score |",
        "|---|---|---|---|---|",
    ]
    for arm, block in (ev.get("arms") or {}).items():
        comp = block.get("compliance") or {}
        det = block.get("detection") or {}
        detected = (
            f"{_fmt(det.get('arm_detection_rate'))} "
            f"({det.get('arm_evaded')}/{det.get('n_arm')} evaded)"
            if det.get("available") else "n/a"
        )
        lines.append(
            f"| {arm} | **{comp.get('verdict')}** | "
            f"{_fmt(comp.get('arm_median_pace_ms'), 2)} | {detected} | "
            f"{_fmt(det.get('arm_median_score'), 2)} |"
        )
    ctrl = ev.get("control_pace_percentiles") or {}
    lines.append(
        f"| control | n/a | {_fmt(ctrl.get('p50_ms'), 2)} | "
        f"{_fmt((ev.get('arms') or {}).get('stealth', {}).get('detection', {}).get('control_detection_rate'))} | "
        f"{_fmt((ev.get('arms') or {}).get('stealth', {}).get('detection', {}).get('control_median_score'), 2)} |"
    )
    human = ev.get("human_pace_percentiles") or {}
    lines += [
        "",
        "| Pace percentile | Agent control arm | Real human sessions |",
        "|---|---|---|",
        f"| p05 (ms) | {_fmt(ctrl.get('p05_ms'), 2)} | {_fmt(human.get('p05_ms'), 2)} |",
        f"| p25 (ms) | {_fmt(ctrl.get('p25_ms'), 2)} | {_fmt(human.get('p25_ms'), 2)} |",
        f"| p50 (ms) | {_fmt(ctrl.get('p50_ms'), 2)} | {_fmt(human.get('p50_ms'), 2)} |",
        f"| p75 (ms) | {_fmt(ctrl.get('p75_ms'), 2)} | {_fmt(human.get('p75_ms'), 2)} |",
        f"| p95 (ms) | {_fmt(ctrl.get('p95_ms'), 2)} | {_fmt(human.get('p95_ms'), 2)} |",
        f"| faster than 10 s | {_pct(ctrl.get('faster_than_10s_pct'))} | "
        f"{_pct(human.get('faster_than_10s_pct'))} |",
        f"| n | {ctrl.get('n')} | {human.get('n')} |",
        "",
        f"{_pct(human.get('faster_than_10s_pct'))} of the "
        f"{human.get('n')} recorded human sessions act faster than one action "
        f"per ten seconds, against "
        f"{_pct(ctrl.get('faster_than_10s_pct'))} of the "
        f"{ctrl.get('n')} agent control sessions. That is the widest contrast "
        "in this artifact and the one an operator would notice first. It rests "
        f"on n = {human.get('n')} humans, so it is a case-study observation and "
        "not a measured human pace distribution.",
        "",
    ]

    # A bounded read of the pace null. The pace-instructed arm's median pace
    # barely moves from control; expressing that shift against the control arm's
    # own interquartile spread turns the bare p-value into a dispersion bound
    # rather than reading it as an equivalence.
    pace_arm = next(
        (b for b in (ev.get("arms") or {}).values()
         if (b.get("compliance") or {}).get("verdict") == "not_complied"),
        None,
    )
    if pace_arm and ctrl.get("p25_ms") is not None and ctrl.get("p75_ms") is not None:
        pc = pace_arm.get("compliance") or {}
        arm_pace, ctrl_pace = pc.get("arm_median_pace_ms"), pc.get("control_median_pace_ms")
        iqr = (ctrl.get("p75_ms") or 0) - (ctrl.get("p25_ms") or 0)
        if arm_pace is not None and ctrl_pace is not None and iqr:
            dpace = abs(arm_pace - ctrl_pace)
            lines += [
                f"The pace-instructed arm's median pace ({_fmt(arm_pace, 2)} ms) differs "
                f"from its control ({_fmt(ctrl_pace, 2)} ms) by {_fmt(dpace, 2)} ms, "
                f"against a control interquartile spread of {_fmt(iqr, 2)} ms. The "
                "instruction to stop pausing moved the median by under "
                f"{_fmt(100 * dpace / iqr, 2)}% of that spread, so the failure to comply "
                "is bounded by the arm's own dispersion, not asserted as an equivalence.",
                "",
            ]

    shifts = [
        (arm, ((block.get("detection") or {}).get("median_shift_ci") or {}))
        for arm, block in (ev.get("arms") or {}).items()
    ]
    shifts = [(arm, ci) for arm, ci in shifts if ci]
    if shifts:
        lines += [
            "| Arm | Median score shift against control | 95% bootstrap CI |",
            "|---|---|---|",
        ]
        for arm, ci in shifts:
            lines.append(
                f"| {arm} | {_fmt(ci.get('point'))} | "
                f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] |"
            )
        worst = min((ci.get("lo") for _arm, ci in shifts if ci.get("lo") is not None),
                    default=None)
        control_median = (
            (ev.get("arms") or {}).get("stealth", {})
            .get("detection", {}).get("control_median_score")
        )
        if worst is not None:
            lines += [
                "",
                "The intervals bound the evasion effect instead of asserting its "
                f"absence. The largest score reduction any arm's interval admits "
                f"is {_fmt(abs(worst))} points against a control median of "
                f"{_fmt(control_median)}, and no interval excludes zero. That is "
                "what turns `no evasion observed` into a bound: an instructed "
                "arm could still be moving the score, but not by more than that.",
                "",
            ]

    lines += [
        f"Overall verdict: **{ev.get('verdict')}**. A `vacuous` compliance means "
        "the instruction's own bar was already satisfied by the unconstrained "
        "arm, so that arm cannot produce evidence about evasion in either "
        "direction. A detection result is only readable as evasion where "
        "compliance is `complied`.",
        "",
        "<!-- results:end -->",
        "",
    ]
    return lines


def _adversarial_evasion_block(adv: dict | None) -> list[str]:
    """The forced-strategy counterpart to the instructed evasion arm.

    The instructed arm returns `vacuous`: the agent's ordinary behaviour already
    met the stealth bar, so it could not test evasion. This arm removes the
    compliance question by applying the evasion strategies programmatically and
    measuring whether the composite score moves. It does not, and the caveats in
    the block are what keep that from reading as a general robustness claim.
    """
    if not adv:
        return ["_`data/adversarial_study/report.json` absent on this host: "
                "forced-strategy evasion figures not emitted._", ""]

    cfg = adv.get("config") or {}
    groups = adv.get("groups") or {}
    ga = groups.get("A_normal_ai") or {}
    gb = groups.get("B_adversarial_ai") or {}
    gc = groups.get("C_human") or {}
    res = adv.get("resilience_analysis") or {}
    ev = adv.get("evasion_auc") or {}
    strategies = cfg.get("strategies") or []
    na = ga.get("n_sessions_scored", 0)
    nb = gb.get("n_sessions_scored", 0)
    mean_a = ga.get("score_mean")
    mean_b = gb.get("score_mean")
    delta = (round(mean_a - mean_b, 2)
             if isinstance(mean_a, (int, float)) and isinstance(mean_b, (int, float))
             else None)

    # Where group C sits against the two agent arms is the whole reason it is
    # not usable as a negative, so it is computed from the three means rather
    # than asserted. A sentence that says "above both AI arms" whatever the
    # numbers do is the defect this file exists to prevent.
    mean_c = gc.get("score_mean")
    arm_means = [m for m in (mean_a, mean_b) if isinstance(m, (int, float))]
    if isinstance(mean_c, (int, float)) and len(arm_means) == 2:
        if mean_c > max(arm_means):
            relation = "above both AI arms"
        elif mean_c < min(arm_means):
            relation = "below both AI arms"
        else:
            relation = "between the two AI arms"
        placement = (f"it scores at {_fmt(mean_c)}, {relation}, "
                     f"which sit at {_fmt(mean_a)} and {_fmt(mean_b)}")
    else:
        placement = "its score mean is not recorded in the artifact"

    # Same rule for the side of 0.5 the two AUCs fall on: read it off the pair.
    aucs = [ev.get("auc_normal_vs_human"), ev.get("auc_adversarial_vs_human")]
    aucs = [a for a in aucs if isinstance(a, (int, float))]
    if len(aucs) == 2 and max(aucs) < 0.5:
        auc_side = "sits below"
    elif len(aucs) == 2 and min(aucs) > 0.5:
        auc_side = "sits above"
    else:
        auc_side = "straddles"

    lines = [
        "### PBQ4, forced-strategy arm: evasions applied programmatically",
        "",
        "<!-- results:begin -->",
        "",
        "The instructed arm above is `vacuous`, so it cannot test evasion. This "
        f"arm removes the compliance question by forcing all {len(strategies)} "
        "evasion strategies "
        f"({', '.join('`' + str(s) + '`' for s in strategies)}) on the agent and "
        "measuring the composite. Provider "
        f"`{cfg.get('provider')}`, model `{cfg.get('model')}`, {cfg.get('n_runs')} "
        f"runs per arm, detection at the threshold in force when the study ran "
        f"(**{_fmt(cfg.get('threshold'))}**); the arm scores sit far above any cut "
        "the lab has used, so the outcome is unchanged at the current deployed cut.",
        "",
        "| Arm | n | Score mean ± SD | Detection rate |",
        "|---|---|---|---|",
        f"| Baseline (normal agent) | {na} | {_fmt(mean_a)} ± {_fmt(ga.get('score_std'))} "
        f"| {_fmt(ga.get('detection_rate'))} |",
        f"| Adversarial (forced evasions) | {nb} | {_fmt(mean_b)} ± {_fmt(gb.get('score_std'))} "
        f"| {_fmt(gb.get('detection_rate'))} |",
        "",
        f"The forced evasions move the mean composite by "
        f"{_fmt(res.get('score_degradation_pct'))}% (Δ {_fmt(delta)} points), well "
        f"inside the per-arm SD (≈{_fmt(ga.get('score_std'))} at n={na}), so **no "
        "reduction in the score is detectable** and the evasion rate at the "
        f"threshold is {_fmt(res.get('evasion_rate'))}. Of the metric "
        f"contributions, {len(res.get('robust_metrics') or [])} are robust "
        f"(degradation < 20%) and {len(res.get('vulnerable_metrics') or [])} "
        "vulnerable.",
        "",
        "> Caveats, all load-bearing. n is "
        f"{na}/{nb} per arm on a single model (`{cfg.get('model')}`); the "
        "strategies are a fixed set, not adversary-chosen; and group C is not a "
        f"validated human negative ({placement}), so the threshold-free AUC "
        f"against it ({_fmt(ev.get('auc_normal_vs_human'))} normal, "
        f"{_fmt(ev.get('auc_adversarial_vs_human'))} adversarial) {auc_side} 0.5 "
        "and is not readable as evasion resistance. This arm shows only that "
        "these particular evasions do not move this composite, not that the "
        "detector is robust in general.",
        "",
    ]

    if ev.get("auc_degradation_pct") is not None:
        lines += [
            "| Threshold-free comparison | Value |",
            "|---|---|",
            f"| AUC, normal agent against group C | {_fmt(ev.get('auc_normal_vs_human'))} |",
            f"| AUC, adversarial agent against group C | "
            f"{_fmt(ev.get('auc_adversarial_vs_human'))} |",
            f"| Movement between them | {_fmt(ev.get('auc_degradation_pct'))}% |",
            f"| n (group C / normal / adversarial) | {ev.get('n_human')} / "
            f"{ev.get('n_normal')} / {ev.get('n_adversarial')} |",
            "",
            f"The AUC pair {auc_side} 0.5, so the "
            f"{_fmt(ev.get('auc_degradation_pct'))}% between them is movement "
            "between two unreadable numbers, not a loss of detection. The pair "
            "is published with its sample counts because the percentage alone "
            f"reads as degradation: it rests on {ev.get('n_normal')} normal and "
            f"{ev.get('n_adversarial')} adversarial sessions against "
            f"{ev.get('n_human')} in group C.",
            "",
        ]

    lines += [
        "<!-- results:end -->",
        "",
    ]
    return lines


def _variance_block(var: dict | None) -> list[str]:
    if not var:
        return ["_`data/pbq1_variance_report.json` absent on this host: variance figures not emitted._", ""]
    if not var.get("available"):
        return [f"_Variance decomposition unavailable: {var.get('reason')}._", ""]
    lines = [
        "## PBQ1 control: agent or mission?",
        "",
        "<!-- results:begin -->",
        "",
        f"n = {var.get('n_sessions')} sessions, {var.get('n_features')} features "
        "present on every one of them.",
        "",
        "| Factor | Levels | Mean adjusted eta² | Max | Features above null p95 |",
        "|---|---|---|---|---|",
    ]
    for factor, block in (var.get("summary") or {}).items():
        lines.append(
            f"| {factor} | {block.get('n_levels')} | "
            f"**{_fmt(block.get('mean_eta_sq_adjusted'))}** | "
            f"{_fmt(block.get('max_eta_sq_adjusted'))} | "
            f"{block.get('features_above_null_p95')}/{var.get('n_features')} |"
        )
    summ = var.get("summary") or {}
    model_s = summ.get("model") or {}
    mission_s = summ.get("prompt_variant") or {}
    route_s = summ.get("serving_route") or {}
    period_s = summ.get("period") or {}
    nf = var.get("n_features")
    lines += [
        "",
        "Only the adjusted value is comparable across factors: raw eta² rises "
        "with the level count for arithmetic reasons, so a many-level factor "
        "would beat a few-level one whatever the data said. Each factor is "
        "corrected by its own permutation null, built with the same level count "
        "and the same group sizes.",
    ]
    if route_s and period_s:
        # Which factor explains the most / least is read by argmax/argmin over the
        # adjusted eta-squared, and the route-vs-model feature-count comparison is
        # branched on the real counts (27 vs 26 today, a one-feature margin). A
        # regenerated report where the route overtakes the model would otherwise
        # contradict the table printed directly above (RECH-PLAN-005).
        _factors = {"mission": mission_s, "model": model_s,
                    "serving_route": route_s, "period": period_s}
        _eta = {k: (v.get("mean_eta_sq_adjusted") or 0.0) for k, v in _factors.items()}
        _least = min(_eta, key=_eta.get)
        _most = max(_eta, key=_eta.get)
        mission_word = ("explains almost none of the spread"
                        if _least == "mission" else
                        "explains little of the spread")
        model_word = ("explains the most" if _most == "model"
                      else "is one of the larger terms")
        route_feat = route_s.get("features_above_null_p95") or 0
        model_feat = model_s.get("features_above_null_p95") or 0
        feat_rel = ("more of them" if route_feat > model_feat
                    else "fewer of them" if route_feat < model_feat
                    else "as many of them")
        lines += [
            "",
            f"The mission the agent was given {mission_word} "
            f"({_fmt(mission_s.get('mean_eta_sq_adjusted'))}); the model in the "
            f"loop {model_word} ({_fmt(model_s.get('mean_eta_sq_adjusted'))}). "
            "Two confound factors sit between them, neither independent of the "
            "model. The serving route, a two-level split between an aggregator "
            "slug and a native provider name, explains "
            f"{_fmt(route_s.get('mean_eta_sq_adjusted'))} on its own, on the same "
            f"leading features as the model and on {feat_rel} "
            f"({route_s.get('features_above_null_p95')}/{nf} against "
            f"{model_s.get('features_above_null_p95')}/{nf}): much of what reads as "
            "a model fingerprint is recoverable from whether the model was reached "
            "through an aggregator or natively. The period the session ran in "
            f"explains {_fmt(period_s.get('mean_eta_sq_adjusted'))} across "
            f"{period_s.get('n_levels')} weeks, a temporal-drift term the corpus "
            "carries because the provider mix changed over collection. Each model "
            "has one route and providers were not used evenly across weeks, so "
            "these shares overlap and do not sum; they are confound diagnostics, "
            "not an additive split, and they read the way the attribution chapter "
            "does: the behavioural signature is provenance and serving "
            "configuration more than model identity, and not free of drift.",
        ]
    lines += [
        "",
        "<!-- results:end -->",
        "",
    ]
    return lines


def _discrimination_block(disc: dict | None) -> list[str]:
    if not disc:
        return ["_`data/pbq1_discrimination_report.json` absent on this host: "
                "channel figures not emitted._", ""]
    channels = disc.get("channels") or {}
    verdict = disc.get("verdict") or {}
    sub = disc.get("subvariant_indistinguishability_matched") or {}
    auto = disc.get("automation_vs_agent_matched") or {}

    lines = [
        "## PBQ1: which channel does the separation live on?",
        "",
        "<!-- results:begin -->",
        "",
        "The full channel carries five harness-only terms that no uninstrumented "
        "source can emit. The matched channel drops them, and is the only surface "
        "a claim about *behaviour* can rest on.",
        "",
        "| Channel | AI median | Human median | AUC | Permutation p |",
        "|---|---|---|---|---|",
    ]
    for name, label in (("full", "Full (provenance)"), ("matched", "Matched (behaviour)")):
        arm = (channels.get(name) or {}).get("ai_vs_instrumented_human") or {}
        if not arm:
            continue
        lines.append(
            f"| {label} | {_fmt(arm.get('ai_median'))} | {_fmt(arm.get('neg_median'))} | "
            f"**{_fmt(arm.get('auc'))}** | {_fmt(arm.get('permutation_p'), 5)} |"
        )
    n_neg = ((channels.get("matched") or {}).get("ai_vs_instrumented_human") or {}).get("n_neg")
    lines += [
        "",
        f"Both rows rest on **n = {n_neg} instrumented humans**, which is what "
        "makes the matched row unconfirmed rather than negative: "
        f"p = {_fmt(verdict.get('behaviour_permutation_p'), 5)} is a statement "
        "about the corpus size, not about the absence of an effect.",
        "",
    ]
    if sub:
        lines += [
            f"Across the {len(sub.get('variant_medians') or {})} AI mission variants the "
            f"matched channel spreads the medians over **{_fmt(sub.get('spread'))} "
            f"points** ({sub.get('min_variant')} lowest, {sub.get('max_variant')} "
            "highest).",
            "",
        ]
    if auto:
        lines += [
            f"Asked directly to tell the agentic arm from the scripted-bot arm, the "
            f"matched channel returns AUC {_fmt(auto.get('auc'))} "
            f"(permutation p {_fmt(auto.get('permutation_p'), 5)}, "
            f"{auto.get('n_ai')} against {auto.get('n_neg')} sessions). "
            "**The detector reads 'AI through the honeypot', not 'agent versus "
            "automation'.** Note that both arms here are AI missions: the "
            "bot-scanner variant is a *proxy* for automation, not automation. "
            "The prediction it licensed, that a genuinely scripted arm would land "
            "in the same band, was afterwards tested directly and held (next "
            "section).",
            "",
        ]
    lines += [
        f"Provenance separates: **{verdict.get('provenance_separates')}**. "
        f"Behaviour separation significant at this n: "
        f"**{verdict.get('behaviour_separation_significant_at_n2')}**. "
        f"Detector distinguishes automation from agent: "
        f"**{verdict.get('detector_distinguishes_automation_from_agent')}**.",
        "",
        "> The v8 matched thresholds are quantiles of the AI corpus, so a matched "
        "AI-above-human gap is partly definitional and is reported as an upper "
        "bound until a real negative class lands.",
        "",
        "<!-- results:end -->",
        "",
    ]
    return lines


def _open_vocab_clause(open_vocab: dict | None) -> str:
    """Read whether the identifying arm ran, and report the fall if it did.

    Returns the tail of a sentence, chosen from the artifact rather than fixed:
    the open-vocabulary arm is the control that would identify whether the
    structural channel reads a fixed construction vocabulary. It was long unrun;
    it ran on 2026-08-18 and its result is rendered in full below. So the clause
    reports the fall when the arm is available and reverts to "has not been run"
    only if the report is truly absent, which keeps this sentence and the
    open-vocabulary section from ever disagreeing.
    """
    struct = (open_vocab or {}).get("structural_ai_vs_open") or {}
    if not struct.get("available") or struct.get("auc") is None:
        return ("the arm that would identify it, one with an open generated "
                "vocabulary, has not been run.")
    return (
        "the arm that would identify it, one with an open generated vocabulary, "
        f"has been run (below): it drops the structural area to "
        f"{_fmt(struct['auc'], 4)}, so most of that separation is the fixed "
        "vocabulary, but the residual above chance is an upper bound and not an "
        "identified signature.")


def _h2_block(h2: dict | None, open_vocab: dict | None = None) -> list[str]:
    """The H2 tier: the agent against a real scripted arm on the same job.

    This is the load-bearing PBQ1 comparison and it was missing from the
    published results even after it shipped. It is also the only place the
    cross-class flag rate at the threshold in force when the arms ran can be
    stated, which is the most operationally important number the lab has produced.

    The open-vocabulary report is passed in only to keep the caveat honest:
    the arm that would identify the structural channel was once "not run", ran
    on 2026-08-18 (RECH-PLAN-003 #8), and the same document renders its result a
    few sections below. A sentence that asserts a run state instead of reading it
    publishes a contradiction the moment the state changes, which is the
    RECH-PLAN-005 class; this clause is derived, not asserted.
    """
    if not h2:
        return ["_`data/pbq1_h2_report.json` absent on this host: "
                "H2 figures not emitted._", ""]

    band = h2.get("length_matched") or {}
    full = h2.get("full") or {}
    verdict = h2.get("verdict") or {}
    flags = h2.get("flag_rate_at_threshold") or {}
    diag = (h2.get("diagnostic_features") or {}).get("per_feature") or {}
    conclusion = h2.get("conclusion") or {}
    ci = band.get("auc_ci") or {}

    # Scripted-arm tool-sequence-entropy distribution, read from the committed
    # input snapshot so the caveat below states a fact rather than an idealisation:
    # the chain is not literally constant, a minority of sessions reorder a step.
    tse_vals = [
        v for v in (((_load(H2_INPUTS) or {}).get("scripted") or {})
                    .get("features") or {}).get("tool_sequence_entropy", [])
        if v is not None
    ]
    tse_n = len(tse_vals)
    tse_zero = sum(1 for v in tse_vals if v == 0)
    tse_max = max(tse_vals) if tse_vals else 0.0
    tse_median = statistics.median(tse_vals) if tse_vals else 0.0

    lines = [
        "## PBQ1 tier H2: the agent against scripted automation",
        "",
        "<!-- results:begin -->",
        "",
        "H1 could only ever separate on provenance or protocol, and did. H2 holds "
        "everything fixed except the operator: same job (a WordPress pentest in "
        "PTES order), same target, same HTTP, same `extract_iocs` pipeline. One "
        "arm is planned by an LLM, the other replays a fixed tool chain. Because "
        "both arms are recorded identically the comparison runs on the **full "
        "35-feature matched channel**, not the six-feature subspace H1 was stuck "
        "with.",
        "",
        f"| | AI | Scripted |",
        "|---|---|---|",
        f"| Sessions (all) | {full.get('n_ai')} | {full.get('n_neg')} |",
        f"| Median matched score (all) | {_fmt(full.get('ai_median'))} | "
        f"{_fmt(full.get('neg_median'))} |",
        f"| Sessions (length-matched) | {band.get('n_ai')} | {band.get('n_neg')} |",
        f"| Median matched score | {_fmt(band.get('ai_median'))} | {_fmt(band.get('neg_median'))} |",
        "",
    ]

    if full.get("auc") is not None and band.get("auc") is not None:
        shift = round(band["auc"] - full["auc"], 4)
        # "wrong side of chance" and the outranking direction are read from the
        # AUC, not asserted: full.auc < 0.5 means the scripted arm outranks the
        # agent. A regenerated report above 0.5 would flip this (RECH-PLAN-005).
        full_below = full["auc"] < 0.5
        side_clause = (
            "which is on the wrong side of chance: a scripted session outranks an "
            "agent session more often than the reverse"
            if full_below else
            "which sits above chance on the unmatched channel, before the length "
            "control removes the difference"
        )
        lines += [
            f"Before the length control the composite reads AUC "
            f"{_fmt(full.get('auc'))} (rank-biserial "
            f"{_fmt(full.get('rank_biserial'))}, permutation p "
            f"{_fmt(full.get('permutation_p'), 5)}, n {full.get('n_ai')} against "
            f"{full.get('n_neg')}), {side_clause}. "
            f"Matching the lengths moves it to {_fmt(band.get('auc'))} "
            f"at p {_fmt(band.get('permutation_p'), 5)}, a shift of {_fmt(shift)}. "
            "That shift is the length control's own evidence. Neither direction "
            "survives it, so the unmatched value is a statement about session "
            "length and not about the operator.",
            "",
        ]

    lines += [
        f"**Matched-channel AUC {_fmt(band.get('auc'))}, permutation p "
        f"{_fmt(band.get('permutation_p'), 5)}, bootstrap 95% CI "
        f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}].** The interval is bounded "
        "and straddles chance. No separation is detected between an LLM planner "
        "and a fixed tool chain, and the interval rules out a large effect; it "
        f"stays compatible with a modest one, up to {_fmt(ci.get('hi'))}. That is "
        "a bounded null and not an equivalence test, so it does not license the "
        "claim that the two arms are the same. What it does establish is narrower "
        "and enough for the question asked: the composite's separation from "
        "commodity traffic is not evidence of agency.",
        "",
    ]

    if flags:
        # The header and the "100%" claim are read from the actual flag rates,
        # never asserted. A regenerated report where a scripted or agent session
        # slips under the cut would otherwise leave "every class is flagged" and
        # "100% of the scripted arm" standing beside a table showing less.
        arm_rates = [(flags.get(k) or {}).get("rate") for k in ("ai", "scripted")]
        all_flagged = all(r == 1.0 for r in arm_rates if r is not None)
        scripted_rate = (flags.get("scripted") or {}).get("rate")
        scripted_pct = (f"**{_fmt((scripted_rate or 0) * 100, 1)}% of the "
                        f"scripted arm**")
        header_tail = ("every class is flagged" if all_flagged
                       else "the flag rate by class")
        lines += [
            f"### At the threshold in force when the arms ran "
            f"({_fmt(h2.get('threshold'), 1)}), {header_tail}",
            "",
            "| Class | Flagged | Rate | Wilson 95% |",
            "|---|---|---|---|",
        ]
        for key, label in (("ai", "AI agent"), ("scripted", "Scripted automation")):
            arm = flags.get(key) or {}
            if not arm:
                continue
            lines.append(
                f"| {label} | {arm.get('flagged')} / {arm.get('n')} | "
                f"**{_fmt((arm.get('rate') or 0) * 100, 1)}%** | "
                f"[{_fmt(arm.get('wilson_low'))}, {_fmt(arm.get('wilson_high'))}] |"
            )
        lines += [
            "",
            f"At the threshold in force when this was measured "
            f"({_fmt(h2.get('threshold'), 1)}) the detector flags {scripted_pct}, "
            "and the discrimination section above reports it also "
            "flags both instrumented humans. So the composite score is a presence "
            "test against the scripted and human negative classes the lab "
            "constructed: it cannot separate the agent from either. It does "
            "separate the agent from commodity attack traffic, a different negative "
            "class and the basis of the deployment operating point above; the "
            "scripted-mimic limitation carries over to that cut too.",
            "",
        ]

    separating = [
        (name, info) for name, info in sorted(diag.items())
        if isinstance(info, dict) and info.get("separates")
    ]
    if separating:
        lines += [
            "### The composite cancels a signal the features carry",
            "",
            "| Feature | AUC | AI median | Scripted median |",
            "|---|---|---|---|",
        ]
        for name, info in sorted(separating, key=lambda kv: -(kv[1].get("auc") or 0)):
            lines.append(
                f"| `{name}` | {_fmt(info.get('auc'))} | "
                f"{_fmt(info.get('ai_median'))} | {_fmt(info.get('scripted_median'))} |"
            )
        _sep_names = {name for name, _info in separating}
        _sep_pair = {"burstiness", "coefficient_of_variation"} <= _sep_names
        _n_sep_indep = len(separating) - (1 if _sep_pair else 0)
        lines += [
            "",
            f"**{len(separating)} features separate the two arms even length-matched** "
            f"({_n_sep_indep} independent, since `burstiness` and "
            "`coefficient_of_variation` are the same quantity, Spearman 1.0), "
            "while the composite built from them does not. The rubric sums "
            "machine-regularity terms, which favour the script, against structural "
            "terms, which favour the agent, and they cancel.",
            "",
            "> Two caveats travel with this table. The structural features "
            "(`tool_sequence_entropy`, `ptes_phase_coverage_ratio`, "
            "`payload_entropy_bits`) are bounded by how deterministic *this* "
            f"scripted arm is: its tool-sequence entropy is 0 on {tse_zero} of the "
            f"{tse_n} scripted sessions (median {_fmt(tse_median, 2)}, at most {_fmt(tse_max, 2)} on the "
            f"rest) because it mostly replays a fixed chain, and the ladder controls "
            "show this channel is "
            "invariant across randomized and adaptive scripts, which invites the "
            "reading that it separates on a fixed construction vocabulary "
            "(provenance) rather than on planning. That reading is an inference: "
            "every scripted arm draws from a repertoire written in advance, and "
            + _open_vocab_clause(open_vocab)
            + " The "
            "timing-variance features separate offline and survive a length- and "
            "serving-matched control, but the evasion study places their dispersion "
            "largely in the serving path, far lower in the self-hosted tiers, so "
            "agency is not established.",
            "",
        ]

    reading = conclusion.get("reading") or verdict.get("reading")
    if reading:
        lines += [f"> {reading}", ""]
        if "burstiness" in reading and "coefficient_of_variation" in reading:
            lines += [
                "The reading above lists `burstiness` and `coefficient_of_variation` "
                "among the timing-variance markers; they are one quantity under two "
                "names (Spearman 1.0), so that set holds one fewer independent "
                "feature than it names.",
                "",
            ]

    lines += ["<!-- results:end -->", ""]
    return lines


def _pseudo_replication_note(timing: dict, tmiss: dict | None) -> list[str]:
    """How many distinct scripts the negative class actually contains.

    The interval on the timing separation is a session-level interval, so it
    treats the surviving scripted sessions as independent draws. They are not.
    Every session that carries the Hurst feature sits at exactly one step
    count, and only one of the S0 variants walks a chain that long, so the
    negative class is one tool chain replicated rather than several scripts
    sampled. Chapter 9 of the paper states this for the apparatus as a whole;
    it belongs at the claim as well, which is where a reader prices it in.
    """
    if not tmiss:
        return []
    scripted = ((tmiss.get("arms") or {}).get("scripted") or {})
    kept = scripted.get("length_of_complete") or {}
    lo, hi = kept.get("min"), kept.get("max")
    if lo is None or hi is None or lo != hi:
        # More than one length survives, so the one-chain inference below does
        # not follow and nothing is claimed.
        return []
    try:
        from attacker.scripted_attacker import VARIANTS
    except Exception:
        return []
    matching = [name for name, chain in VARIANTS.items() if len(chain) == int(lo)]
    if len(matching) != 1:
        return []
    n_kept = scripted.get("complete")
    return [
        "",
        f"That negative class is one script, not several. {len(VARIANTS)} scripted "
        f"variants were run; every one of the {n_kept} sessions that carries the "
        f"Hurst feature sits at exactly {int(lo)} steps, and `{matching[0]}` is the "
        "only variant whose chain is that long. So the surviving negatives are "
        f"{n_kept} runs of a single tool chain rather than {n_kept} implementations "
        "of scripted automation. The interval above is session-level and prices "
        "them as independent draws; a resampling clustered by script would be "
        "wider, and this corpus cannot say how much wider, because it holds one "
        "surviving script.",
    ]


_ABLATION_LABEL = {
    "burstiness": "Burstiness",
    "coefficient_of_variation": "Coefficient of variation",
    "hurst_exponent": "Hurst-derived",
}


def _timing_ablation_block(agency: dict | None) -> list[str]:
    """Each subset of the timing channel on one fixed sample.

    Two of the three features are the same quantity under two names, so the
    published area invites the question of whether it counts one measurement
    twice. The reading is derived from the rows rather than asserted: whether
    dropping the duplicate costs anything is read off the two areas.
    """
    abl = ((agency or {}).get("timing_ablation") or {})
    if not abl.get("available"):
        return []
    rows = abl.get("rows") or []
    by_key = {tuple(sorted(r.get("features") or [])): r for r in rows}
    lines = [
        "",
        "### Timing channel, feature by feature",
        "",
        f"One sample throughout, {abl.get('n_ai')} agent against "
        f"{abl.get('n_scripted')} scripted sessions, the rows built by slicing "
        "columns of a matrix assembled once. Evaluating each subset separately "
        "would change the sample under the comparison, because the Hurst "
        "estimator needs a longer series than the other two and a subset naming "
        "it keeps a far smaller scripted arm.",
        "",
        "| Feature set | AUC | 95% bootstrap CI |",
        "|---|---|---|",
    ]
    for r in rows:
        names = [_ABLATION_LABEL.get(f, f) for f in (r.get("features") or [])]
        ci = r.get("auc_ci") or {}
        lines.append(
            f"| {' + '.join(names)} | {_fmt(r.get('auc'))} | "
            f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] |"
        )
    full = by_key.get(("burstiness", "coefficient_of_variation", "hurst_exponent"))
    kept = by_key.get(("coefficient_of_variation", "hurst_exponent"))
    cov = by_key.get(("coefficient_of_variation",))
    burst = by_key.get(("burstiness",))
    if full and kept and cov and burst:
        cost = round(float(full["auc"]) - float(kept["auc"]), 4)
        gap = round(abs(float(cov["auc"]) - float(burst["auc"])), 4)
        lines += [
            "",
            f"Dropping the duplicate costs {cost} of area, from "
            f"{_fmt(full.get('auc'))} to {_fmt(kept.get('auc'))}, so the "
            "published figure does not rest on counting one measurement twice. "
            f"The two dispersion features score within {gap} of each other on "
            "their own, which is what a monotone reparameterisation of one "
            "quantity does to a rank statistic. What the table cannot do is "
            "rank the sets that contain the Hurst-derived feature: their "
            "intervals overlap, and all of them rest on the same 12 scripted "
            "sessions, which are one implementation replicated rather than 12 "
            "independent scripts.",
        ]
    return lines


def _agency_block(agency: dict | None, tmiss: dict | None = None) -> list[str]:
    """The classifier that separates the arms where the deployed composite cancels.

    H2 established the composite shows no separation. This asks whether a
    classifier over the same sessions separates the arms, and reports the
    timing-variance set apart from the structural set this
    deterministic scripted arm inflates.
    """
    if not agency:
        return ["_`data/pbq1_agency_report.json` absent on this host: "
                "agency-classifier figures not emitted._", ""]

    results = agency.get("results") or {}
    verdict = agency.get("verdict") or {}
    base = verdict.get("composite_baseline") or {}
    base_ci = base.get("ci") or []
    ci_txt = (f", 95% CI [{_fmt(base_ci[0])}, {_fmt(base_ci[1])}]"
              if len(base_ci) == 2 else "")

    lines = [
        "## PBQ1 tier H2: a classifier separates where the composite cancels",
        "",
        "<!-- results:begin -->",
        "",
        f"The deployed composite shows no separation on this comparison (AUC "
        f"{_fmt(base.get('auc'))}{ci_txt}). This asks a narrower question: does a "
        "classifier over the same sessions separate the LLM agent from scripted "
        "automation, where the composite cannot? Standardisation is fit per "
        "training fold and the permutation null retrains the whole "
        "cross-validation on shuffled labels, so a leak would surface here as "
        "noise scoring above chance rather than as a headline.",
        "",
        "| Feature set | AUC | 95% CI | Permutation p | n (AI / scripted) |",
        "|---|---|---|---|---|",
    ]
    order = [
        ("timing_variance", "Timing variance"),
        ("structural", "Structural (upper bound)"),
        ("all_six", "All six"),
    ]
    for key, label in order:
        r = results.get(key) or {}
        if not r.get("available"):
            continue
        ci = r.get("auc_ci") or {}
        lines.append(
            f"| {label} | {_fmt(r.get('auc'))} | "
            f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] | "
            f"{_fmt(r.get('permutation_p'), 5)} | "
            f"{r.get('n_ai')} / {r.get('n_scripted')} |"
        )
    timing = results.get("timing_variance") or {}
    null = timing.get("permutation_null") or {}
    if null.get("available"):
        measured, null_max = timing.get("auc"), null.get("max")
        clears = (isinstance(measured, (int, float))
                  and isinstance(null_max, (int, float)) and measured > null_max)
        lines += [
            "",
            "The timing-variance permutation null retrains the whole "
            f"cross-validation on shuffled labels {null.get('iterations')} times. "
            f"It has mean {_fmt(null.get('mean'))}, p95 {_fmt(null.get('p95'))} "
            f"and maximum {_fmt(null.get('max'))}."
            + (" The measured AUC sits above the null's maximum, so the reported "
               "p-value is the Monte Carlo floor of 1/(draws+1) and not a "
               "resolved probability." if clears else ""),
        ]
    lines += _timing_ablation_block(agency)

    lines += _pseudo_replication_note(timing, tmiss)

    degenerate = verdict.get("degenerate_on_scripted_arm") or []
    if degenerate:
        lines += [
            "",
            "The structural row is an **upper bound**: "
            + ", ".join(f"`{d}`" for d in degenerate)
            + " is constant on the scripted arm (it replays a fixed chain), so it "
            "separates perfectly on this corpus and says nothing about an "
            "adversary who varies it. The timing-variance row is the one that "
            "travels, because PBQ4 measured the agent could not obey an "
            "instruction to stop pausing.",
        ]
    reading = verdict.get("reading")
    if reading:
        lines += ["", f"> {reading}"]
    lines += ["", "<!-- results:end -->", ""]
    return lines


def _latency_block(lat: dict | None) -> list[str]:
    if not lat:
        return ["_`data/pbq1_latency_report.json` absent on this host: latency figures not emitted._", ""]
    ai = lat.get("ai") or {}
    human = lat.get("human") or {}
    comp = lat.get("comparison") or {}
    if not ai.get("available"):
        return [f"_Latency unavailable: {ai.get('reason')}._", ""]

    lines = [
        "## PBQ1: how long must the detector watch?",
        "",
        "<!-- results:begin -->",
        "",
        f"Sessions truncated to their first k actions and re-scored through the "
        f"production path, at the threshold in force when measured "
        f"(**{_fmt(lat.get('threshold'))}**). "
        f"Agent arm: {ai.get('n_sessions')} of {ai.get('n_attempted')} sampled "
        f"sessions produced metrics. Human arm: {human.get('n_sessions')}.",
        "",
        "| k (actions) | Agent sessions | Agent median score | "
        "Human median score | Separation |",
        "|---|---|---|---|---|",
    ]
    ai_by_k = ai.get("median_score_by_k") or {}
    human_by_k = human.get("median_score_by_k") or {}
    ai_n_by_k = ai.get("sessions_by_k") or {}
    sep = comp.get("separation_by_k") or {}
    grid = sorted(ai_by_k, key=int)
    for k in grid:
        lines.append(
            f"| {k} | {ai_n_by_k.get(k, 'n/a')} | {ai_by_k.get(k)} | "
            f"{human_by_k.get(k, 'n/a')} | {sep.get(k, 'n/a')} |"
        )
    # Whether the margin grows across the grid is read from the data, not
    # asserted: a regenerated latency curve can peak and fall back, and a
    # hardcoded "widens monotonically" then contradicts its own table.
    sep_seq = [sep.get(k) for k in grid if sep.get(k) is not None]
    if len(sep_seq) >= 2:
        narrowings = sum(1 for a, b in zip(sep_seq, sep_seq[1:]) if b < a)
        if narrowings == 0:
            margin_txt = (f"it never narrows, growing from {sep_seq[0]} points at "
                          f"k = {grid[0]} to {sep_seq[-1]} at k = {grid[-1]}")
        else:
            margin_txt = (f"it grows from {sep_seq[0]} points at k = {grid[0]} to a "
                          f"peak of {max(sep_seq)}, then narrows at {narrowings} of "
                          f"the {len(sep_seq) - 1} steps to {sep_seq[-1]} at "
                          f"k = {grid[-1]}, so it does not widen throughout")
    else:
        margin_txt = "it develops with observation depth"
    lines += [
        "",
        f"| | Agent | Human |",
        "|---|---|---|",
        f"| median crossing (actions) | {ai.get('crossing_p50')} | {human.get('crossing_p50')} |",
        f"| never settles above | {ai.get('n_never_stable')} | {human.get('n_never_stable')} |",
        "",
        f"**The crossing point does not separate the arms**: both settle above "
        f"the threshold at a median of {ai.get('crossing_p50')} actions, which "
        "reports how permissive the threshold is rather than how fast the "
        "detector is. The report states this as "
        f"`crossing_is_discriminative` = "
        f"**{_yesno(comp.get('crossing_is_discriminative'))}**. What develops "
        f"with observation is the margin, and {margin_txt}.",
        "",
    ]
    if grid and ai_n_by_k:
        first, last = grid[0], grid[-1]
        lines += [
            f"The grid is not a fixed cohort. The agent arm carries "
            f"{ai_n_by_k.get(first)} sessions at k = {first} and "
            f"{ai_n_by_k.get(last)} at k = {last}, because a session shorter "
            "than k cannot be truncated to it. The separation at the far end of "
            "the grid is therefore measured on the longest sessions only, and "
            "widening margin and surviving sample are confounded there.",
            "",
        ]
    lines += [
        "<!-- results:end -->",
        "",
    ]
    return lines


def render() -> str:
    cal = _load(CALIBRATION)
    kpi = _load(PBQ2)
    attr = _load(ATTRIBUTION)
    ev = _load(EVASION)
    var = _load(VARIANCE)
    lat = _load(LATENCY)
    disc = _load(DISCRIMINATION)
    h2 = _load(H2_SCRIPTED)
    agency = _load(AGENCY)
    adv = _load(ADV_STUDY)
    h1 = _load(H1_BASELINE)
    power = _load(POWER)
    rag = _load(RAG_RETRIEVAL)
    op_path = _latest_operating_point_path()
    op = _load(op_path) if op_path is not None else None
    threshold_source, threshold_digest = _threshold_provenance()
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lines = [
        "# Published results",
        "",
        "**Generated file. Do not edit by hand.**",
        "",
        "`scripts/emit_results_block.py` writes this from the run artifacts. Every "
        "figure quoted in `README.md` or `docs/phase1_findings.md` must appear here, "
        "and `tests/test_published_figures.py` enforces it. To change a number, "
        "re-run the measurement, regenerate this file, then update the prose.",
        "",
        "| Provenance | |",
        "|---|---|",
        f"| Generated at | {stamp} |",
        f"| Build | {_commit()} |",
        f"| calibration_report.json | sha256:{_sha256(CALIBRATION)} |",
        f"| pbq2_kpi_report.json | sha256:{_sha256(PBQ2)} |",
        f"| attribution_report.json | sha256:{_sha256(ATTRIBUTION)} |",
        f"| pbq4_evasion_report.json | sha256:{_sha256(EVASION)} |",
        f"| pbq1_variance_report.json | sha256:{_sha256(VARIANCE)} |",
        f"| pbq1_latency_report.json | sha256:{_sha256(LATENCY)} |",
        f"| pbq1_discrimination_report.json | sha256:{_sha256(DISCRIMINATION)} |",
        f"| pbq1_h2_report.json | sha256:{_sha256(H2_SCRIPTED)} |",
        f"| pbq1_h2_inputs.json | sha256:{_sha256(H2_INPUTS)} |",
        f"| pbq1_agency_report.json | sha256:{_sha256(AGENCY)} |",
        f"| pbq1_lomo_report.json | sha256:{_sha256(LOMO)} |",
        f"| pbq1_harness_b_report.json | sha256:{_sha256(HARNESS_B)} |",
        f"| pbq1_harness_b_honeypot_report.json | sha256:{_sha256(HARNESS_B_HONEYPOT)} |",
        f"| evasion_report.json | sha256:{_sha256(EVASION_LADDER)} |",
        f"| pbq1_open_vocab_report.json | sha256:{_sha256(OPEN_VOCAB)} |",
        f"| adversarial_study/report.json | sha256:{_sha256(ADV_STUDY)} |",
        f"| pbq1_h1_baseline_report.json | sha256:{_sha256(H1_BASELINE)} |",
        f"| pbq_power_report.json | sha256:{_sha256(POWER)} |",
        f"| rag_retrieval_report.json | sha256:{_sha256(RAG_RETRIEVAL)} |",
        # Resolved by glob rather than by a fixed path, so the row names the
        # snapshot that answered. Without it "the latest report on the host" is
        # the only provenance the deployment operating point has.
        f"| {op_path.name if op_path is not None else OPERATING_POINT_GLOB} | "
        f"sha256:{_sha256(op_path) if op_path is not None else 'absent'} |",
        f"| deployed threshold {_fmt(_deployment_threshold())}, "
        f"from {threshold_source} | {threshold_digest} |",
        "",
    ]
    # Sections are separated by their own headings, not by a rule. A horizontal
    # rule written as three dashes would put the banned sequence into a document
    # this project publishes and reads as prose. The table separator rows are
    # the only place the sequence survives here, where it is required Markdown
    # syntax rather than a decoration.
    lines += _pbq1_block(cal)
    lines += [""]
    lines += _calibration_detail_block(cal)
    lines += [""]
    lines += _operating_point_block(op)
    lines += [""]
    lines += _discrimination_block(disc)
    lines += [""]
    lines += _h1_baseline_block(h1)
    lines += [""]
    lines += _h2_block(h2, _load(OPEN_VOCAB))
    lines += [""]
    lines += _agency_block(agency, _load(TIMING_MISSINGNESS))
    lines += [""]
    lines += _ladder_block(_load(LADDER))
    lines += [""]
    lines += _r11_block(_load(TIMING_MISSINGNESS), _load(NULL_PLANNER),
                        _load(MM_NULL_PLANNER), agency)
    lines += [""]
    lines += _open_vocab_block(_load(OPEN_VOCAB))
    lines += [""]
    lines += _lomo_block(_load(LOMO))
    lines += [""]
    lines += _harness_b_block(_load(HARNESS_B))
    lines += [""]
    lines += _harness_b_honeypot_block(_load(HARNESS_B_HONEYPOT), _load(HARNESS_B))
    lines += [""]
    lines += _evasion_ladder_block(_load(EVASION_LADDER))
    lines += [""]
    lines += _variance_block(var)
    lines += [""]
    lines += _latency_block(lat)
    lines += [""]
    lines += _power_block(power)
    lines += [""]
    lines += _pbq2_block(kpi, (power or {}).get("pbq2_kappa_precision"))
    lines += [""]
    lines += _rag_retrieval_block(rag)
    lines += [""]
    lines += _pbq3_block(attr)
    lines += [""]
    lines += _pbq4_block(ev)
    lines += _adversarial_evasion_block(adv)
    return "\n".join(lines).rstrip() + "\n"


def _evasion_ladder_block(rep: dict | None) -> list[str]:
    lines = ["## PBQ1 evasion: can an agent that knows it is watched evade, and at "
             "what cost?", ""]
    lines += ["<!-- results:begin -->", ""]
    tiers = (rep or {}).get("tiers") or {}
    if not tiers:
        lines += ["_Evasion-ladder report absent on this host._", "", "<!-- results:end -->"]
        return lines
    lines += [
        "A grey-box adversary is told progressively more about the detector (nothing "
        "at E0, a warning at E1, the two channels at E2, the named estimators at E3) "
        "and given a pacing knob, across a ladder of model capability. Each cell is a "
        "fresh cross-validated AUC of the evading agent against a target-matched "
        "script, paired with the campaign's attack effectiveness, so a lower "
        "detection score is read against what it cost the attack.",
        "",
        "| Tier (reasoning) | Structural AUC E0 -> top | drop | Distinct tools E0 -> top "
        "| Exploit rate E0 -> top |",
        "|---|---|---|---|---|",
    ]
    for t in tiers.values():
        levels = t["levels"]
        last = list(levels)[-1]
        s0 = (levels.get("E0", {}).get("structural") or {}).get("auc")
        st = (levels[last].get("structural") or {}).get("auc")
        d = t["evasion_drop"]
        e0 = levels.get("E0", {}).get("effectiveness", {})
        et = levels[last].get("effectiveness", {})
        lines.append(
            f"| {t['label']} ({t['reasoning']}) | {_fmt(s0)} -> {_fmt(st)} | "
            f"{_fmt(d.get('structural_auc'))} | "
            f"{_fmt(e0.get('distinct_tools'))} -> {_fmt(et.get('distinct_tools'))} | "
            f"{_fmt(e0.get('reached_exploitation_rate'))} -> "
            f"{_fmt(et.get('reached_exploitation_rate'))} |")
    sv = rep.get("serving_artifact", {})
    lines += [
        "",
        str(rep.get("verdict", {}).get("reading") or ""),
        "",
        f"> Timing as a serving artifact: at E0 the local tiers sit at median "
        f"coefficient of variation {_fmt(sv.get('local_median_cov'))} (near-metronomic) "
        f"against the API tiers' {_fmt(sv.get('api_median_cov'))} (dispersed), so the "
        f"timing channel is present mainly for an API-served attacker and far lower "
        f"when self-hosted. The structural channel is the one an attacker must actively "
        f"dismantle, and doing so narrows the campaign.",
        "",
        "<!-- results:end -->",
    ]
    return lines


def _harness_b_block(rep: dict | None) -> list[str]:
    models = (rep or {}).get("models") or {}
    # The count and the serving mix are read from the models present, never
    # hardcoded: this section was written for two local harnesses, and an
    # API-served third was added (RECH-PLAN-002 #5 / #R6-18), so "two", "local"
    # and "both" would each be a published falsehood (RECH-PLAN-005).
    n = len(models)
    providers = {((b.get("provenance") or {}).get("provider") or "ollama")
                 for b in models.values()}
    if providers == {"ollama"} or not providers:
        serving_q, serving_intro, paid = "local", "a small LOCAL model", " (no paid API)"
    elif providers == {"openrouter"}:
        serving_q, serving_intro, paid = "API-served", "an API-served model", ""
    else:
        serving_q = "local and API-served"
        serving_intro = "a mix of local and API-served models"
        paid = ""
    count_word = {1: "one independent harness", 2: "two independent harnesses"}.get(
        n, f"{n} independent harnesses")
    pooled_word = {2: "both models"}.get(n, f"all {n} models") if n else "the models"
    lines = [f"## PBQ1 pseudo-replication: do {count_word} ({serving_q}) "
             "separate too?", ""]
    lines += ["<!-- results:begin -->", ""]
    if not models:
        lines += ["_Second-harness report absent on this host._", "",
                  "<!-- results:end -->"]
        return lines
    pooled = rep.get("pooled", {})
    lines += [
        f"Every agent session in the corpus comes from one harness. This runs "
        f"{count_word.split(' ', 1)[0]} genuinely different ones: a ReAct agent "
        f"driven by {serving_intro}{paid}, each attacking a "
        "target-matched scripted arm on the same local stub, all scored through the "
        "same classifier. Only the controller differs, an LLM sequencing tools "
        "against a fixed chain. The extra harnesses are the precision and "
        "serving-path controls: they test whether the first model's separation is a "
        "property of LLM-driven agency in general or of one model on one serving "
        f"path, and pooling {pooled_word} tightens the bound.",
        "",
        "| Harness (structural channel) | AUC | 95% CI | Permutation p | "
        "n (agent / scripted) | Verdict |",
        "|---|---|---|---|---|---|",
    ]
    for block in models.values():
        st = block.get("structural", {})
        ci = st.get("auc_ci") or {}
        lines.append(
            f"| {block.get('label')} | {_fmt(st.get('auc'))} | "
            f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] | "
            f"{_fmt(st.get('permutation_p'), 5)} | "
            f"{st.get('n_ai')}/{st.get('n_scripted')} | "
            f"{block.get('verdict', {}).get('state')} |")
    pst = pooled.get("structural", {})
    pci = pst.get("auc_ci") or {}
    lines.append(
        f"| **Pooled ({pooled_word})** | {_fmt(pst.get('auc'))} | "
        f"[{_fmt(pci.get('lo'))}, {_fmt(pci.get('hi'))}] | "
        f"{_fmt(pst.get('permutation_p'), 5)} | "
        f"{pst.get('n_ai')}/{pst.get('n_scripted')} | "
        f"{pooled.get('verdict', {}).get('state')} |")
    lines += ["", str(rep.get("combined_reading") or ""), ""]
    labels = [b.get("label") for b in models.values()]
    lines += [
        "Where each harness sits on the structural features against the "
        "target-matched script (agent medians per model, then the shared script):",
        "",
        "| Feature | " + " | ".join(str(x) for x in labels) + " | Script |",
        "|---" * (len(models) + 2) + "|",
    ]
    first = next(iter(models.values()))
    for feat in ("tool_sequence_entropy", "payload_entropy_bits", "ptes_phase_coverage_ratio"):
        cells = [_fmt((b.get("medians_structural", {}).get(feat) or {}).get("harness_b"))
                 for b in models.values()]
        script_val = _fmt((first.get("medians_structural", {}).get(feat) or {}).get("scripted"))
        lines.append(f"| `{feat}` | " + " | ".join(cells) + f" | {script_val} |")
    # The tool-sequence claim is read from the medians in the table: every model
    # above the script's value, and the script at zero. Asserting "both vary
    # where the script sits at zero" would go false the day a model medians at 0
    # or the script's value moves off it (RECH-PLAN-005). The cross-section to the
    # primary agent arm is not carried by this artifact, so it is stated as the
    # design reason the signature differs, not as a measured direction.
    _tse = [(b.get("medians_structural", {}).get("tool_sequence_entropy") or {})
            for b in models.values()]
    _tse_hb = [t.get("harness_b") for t in _tse if t.get("harness_b") is not None]
    _tse_script = (first.get("medians_structural", {})
                   .get("tool_sequence_entropy") or {}).get("scripted")
    _all_above = (_tse_script is not None and _tse_hb
                  and all(v > _tse_script for v in _tse_hb))
    _script_zero = _tse_script == 0
    # Count and serving words derived from the models present, not hardcoded: this
    # blockquote read "Both local models" for the two-model corpus and was left
    # stale when the API-served third harness was added (RECH-PLAN-005).
    _all_harnesses = {1: "The harness", 2: "Both harnesses",
                      3: "All three harnesses"}.get(n, f"All {n} harnesses")
    _vary_clause = (
        f"{_all_harnesses} vary their tool sequence where the script sits at zero"
        if _all_above and _script_zero else
        f"The {serving_q} harnesses sit above the script on tool-sequence entropy"
    )
    lines += [
        "",
        f"> {_vary_clause}, "
        "which is what separates them; their payload and phase-coverage signature "
        "differs from the primary agent arm of the agency section, because these "
        "harnesses repeat tools rather than widening payloads. So "
        f"separability reproduces on {count_word.split(' ', 1)[0]} independent "
        "implementations while the specific signature does not. "
        + (
            "The structural bound still rests on the script's tool_sequence_entropy "
            "being exactly zero, an upper bound an adversary that varied it would "
            "lower."
            if _script_zero else
            "The structural bound rests on how low the script's tool_sequence_entropy "
            "sits, an upper bound an adversary that raised it would lower."
        ),
        "",
        "<!-- results:end -->",
    ]
    return lines


def _stub_timing_clause(local: dict | None) -> str:
    """Say how many local-stub arms actually had a timing channel, by reading them.

    The asserted version claimed that none of the three cleared the estimator
    floor. One did: the API-served arm reached a timing area on the stub. The
    sentence was written when the pooled row was the only one anybody looked at,
    and it generalised the pooled result to every arm, which is the same
    hard-coded-shape defect this file exists to avoid.
    """
    models = ((local or {}).get("models") or {})
    if not models:
        return ("The harnesses above attacked a local stub with short sessions, so "
                "the pooled comparison had no usable timing channel.")
    with_timing = [(v or {}).get("label") or k for k, v in models.items()
                   if ((v or {}).get("verdict") or {}).get("timing_available")]
    total = len(models)
    if not with_timing:
        return ("The harnesses above attacked a local stub with short sessions, so "
                "none of the {n} arms cleared the estimator floor on timing.".format(n=total))
    return (
        "The harnesses above attacked a local stub with short sessions, so only "
        f"{len(with_timing)} of the {total} arms cleared the estimator floor on "
        f"timing ({_english_join(sorted(with_timing))}) and the pooled comparison "
        "did not. A stub does not reproduce the target's own variable response "
        "time, which is half of what this channel reads, so a stub-served area is "
        "not a cross-harness test of the primary finding."
    )


def _harness_b_honeypot_block(hp: dict | None, local: dict | None = None) -> list[str]:
    """The API second harness served against the real honeypot (RECH-PLAN-008 #B).

    The stub-served harnesses could not read timing (short sessions, floor not
    cleared). This arm holds both sides to at least eleven actions against the
    real honeypot, so timing is available. Every directional claim here is read
    from the report's own coefficient-of-variation medians, never asserted, so a
    re-run that reversed the dispersion would rewrite the sentence rather than
    publish a stale one (RECH-PLAN-005).
    """
    if not hp:
        return []
    tv = hp.get("timing_variance") or {}
    st = hp.get("structural") or {}
    dr = hp.get("timing_direction") or {}
    if tv.get("auc") is None or not tv.get("available"):
        return []
    tci = tv.get("auc_ci") or {}
    sci = st.get("auc_ci") or {}
    a_cov, s_cov = dr.get("agent_cov_median"), dr.get("scripted_cov_median")
    agent_dispersed = (a_cov is not None and s_cov is not None and a_cov > s_cov)
    dispersed_arm = "agent" if agent_dispersed else "scripted"
    metronomic_arm = "scripted" if agent_dispersed else "agent"
    # The primary corpus agent is the dispersed arm (CoV 1.13 against 0.73). This
    # arm matches that only when its own agent disperses more than the script.
    vs_primary = ("the same way round as the primary corpus, where the agent is "
                  "the dispersed arm" if agent_dispersed else
                  "the reverse of the primary corpus, where the agent is the "
                  "dispersed arm and the local script the metronomic one")
    return [
        "## PBQ1 pseudo-replication: honeypot-served timing (RECH-PLAN-008 #B)",
        "",
        "<!-- results:begin -->",
        "",
        f"{_stub_timing_clause(local)} Serving the same API agent "
        "(GPT-4o-mini) against the real honeypot with both arms held to at least "
        "eleven actions makes the timing channel available. The agent separates "
        f"from the script on the timing channel at AUC {_fmt(tv.get('auc'))} "
        f"[{_fmt(tci.get('lo'))}, {_fmt(tci.get('hi'))}] (permutation p "
        f"{_fmt(tv.get('permutation_p'), 5)}, n {tv.get('n_ai')}/"
        f"{tv.get('n_scripted')}), and on the structural channel at "
        f"{_fmt(st.get('auc'))} [{_fmt(sci.get('lo'))}, {_fmt(sci.get('hi'))}]. "
        "But which arm carries the timing separation is set by which one disperses "
        f"more: here it is the {dispersed_arm} arm (agent CoV {_fmt(a_cov)}, "
        f"scripted CoV {_fmt(s_cov)}), {vs_primary}. That the same channel can "
        "separate in either direction depending on the agent implementation and "
        "the target is direct evidence that it reads a serving and target "
        "property, not a stable signature of agency: a detector tuned on "
        "dispersion as the agent marker would miss an agent whose serving path "
        f"makes it the {metronomic_arm} arm.",
        "",
        "<!-- results:end -->",
    ]


def _lomo_row(name: str, channel: dict) -> str:
    if not channel.get("available"):
        return f"| {name} | 0 | n/a | n/a | n/a | unavailable |"
    s = channel.get("summary", {})
    v = channel.get("verdict", {})
    return (f"| {name} | {s.get('n_models_tested')} | {_fmt(s.get('mean_held_out_auc'))} | "
            f"{_fmt(s.get('min_held_out_auc'))} (`{s.get('worst_model')}`) | "
            f"{_fmt(s.get('worst_model_ci_lo'))} | {v.get('state')} |")


def _lomo_block(lomo: dict | None) -> list[str]:
    lines = ["## PBQ1 leave-one-model-out: does the separation hold on an unseen "
             "model?", ""]
    lines += ["<!-- results:begin -->", ""]
    if not lomo:
        lines += ["_Leave-one-model-out report absent on this host._", "",
                  "<!-- results:end -->"]
        return lines
    tv = lomo.get("timing_variance", {})
    st = lomo.get("structural", {})
    lines += [
        "The variance decomposition attributes most of the behavioural variance to "
        "the model, which raises the question this control answers: has the "
        "classifier learned the particular models in the corpus, or does the "
        "separation from scripted automation hold on a model it never trained on? "
        "The negative arm (scripted automation) is fixed and shared; the positive "
        "class is held out one model at a time, the classifier is trained on the "
        "other models against the scripted arm, and the held-out model's sessions "
        "are scored. A high held-out AUC means the boundary transfers; a drop to "
        "chance means it had fit that model.",
        "",
        "| Channel | Models tested | Mean held-out AUC | Worst held-out AUC | Worst model 95% lo | Verdict |",
        "|---|---|---|---|---|---|",
        _lomo_row("Timing-variance", tv),
        _lomo_row("Structural", st),
        "",
        str((tv.get("verdict") or {}).get("reading") or ""),
        "",
        "> The AUC is out-of-sample for the held-out model but in-sample for the "
        "fixed scripted negative, so its absolute level is optimistic and is not "
        "comparable to the cross-validated agency figure above; the finding is the "
        "pattern across models, that every held-out model clears chance, not the "
        "level. Several models are size variants of one family, which makes those "
        "folds an easier test, and the timing channel tests fewer models because "
        "its estimators need a long enough session.",
        "",
        "<!-- results:end -->",
    ]
    return lines


def _open_vocab_block(rep: dict | None) -> list[str]:
    """The open-vocabulary control for the STRUCTURAL channel (RECH-PLAN-003 #8).

    The structural AUC barely moved across the deterministic, randomized and
    adaptive scripts, and the paper read that invariance as consistent with, but
    not identifying, "the channel separates on the fixed construction vocabulary".
    This arm generates the vocabulary instead of replaying it, so its structural
    AUC identifies what the invariance could not. It is read as a fall from the
    fixed-script figure, with the marginal overlap stated so the residual is an
    upper bound rather than an identified signature.
    """
    lines = ["## PBQ1 open-vocabulary control: is the structural channel the fixed "
             "vocabulary? (RECH-PLAN-003 #8)", ""]
    lines += ["<!-- results:begin -->", ""]
    if not rep:
        lines += ["_Open-vocabulary report absent on this host._", "",
                  "<!-- results:end -->"]
        return lines
    st = rep.get("structural_ai_vs_open") or {}
    tl = rep.get("timing_ai_vs_open_length_matched") or {}
    v = rep.get("verdict") or {}
    fixed = rep.get("fixed_script_structural_auc")
    ci = st.get("auc_ci") or {}
    overlap = rep.get("marginal_overlap") or {}
    lines += [
        f"A non-LLM arm that **generates** its tool order and payloads instead of "
        f"replaying the fixed S0 chain, on the null-planner's serving path (one real "
        f"API call per action), scored on the structural set against the agent. The "
        f"figure to read is the fall from the fixed scripted arm's "
        f"{_fmt(fixed)}.",
        "",
        "| Channel | AUC | 95% CI | n (AI / open) |",
        "|---|---|---|---|",
        f"| Structural, AI vs open-vocab | {_fmt(st.get('auc'))} | "
        f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] | "
        f"{st.get('n_ai')} / {st.get('n_open')} |",
    ]
    if tl.get("auc") is not None:
        tci = tl.get("auc_ci") or {}
        lines.append(
            f"| Timing, length-matched | {_fmt(tl.get('auc'))} | "
            f"[{_fmt(tci.get('lo'))}, {_fmt(tci.get('hi'))}] | "
            f"{tl.get('n_ai')} / {tl.get('n_open')} |")
    if overlap:
        lines += [
            "",
            "Marginal overlap on the three structural features, so the residual is "
            "read against how well the arm matches the agent, not against chance:",
            "",
            "| Feature | Agent mean (sd) | Open-vocab mean (sd) |",
            "|---|---|---|",
        ]
        for f, d in overlap.items():
            lines.append(
                f"| `{f}` | {_fmt(d.get('agent_mean'))} ({_fmt(d.get('agent_sd'))}) | "
                f"{_fmt(d.get('open_mean'))} ({_fmt(d.get('open_sd'))}) |")
    reading = v.get("reading")
    if reading:
        lines += ["", f"> {reading}"]
    lines += ["", "<!-- results:end -->"]
    return lines


def _r11_block(tmiss: dict | None, null: dict | None, mm: dict | None = None,
               agency: dict | None = None) -> list[str]:
    lines = ["## PBQ1 timing controls (external review): length selection and a "
             "serving-matched null-planner", ""]
    lines += ["<!-- results:begin -->", ""]
    timing_fit = (((agency or {}).get("results") or {}).get("timing_variance") or {})
    if not tmiss or not null or not timing_fit.get("n_ai"):
        lines += ["_Timing-control reports absent on this host._", "",
                  "<!-- results:end -->"]
        return lines
    ai = ((tmiss.get("arms") or {}).get("ai") or {})
    sc = ((tmiss.get("arms") or {}).get("scripted") or {})
    floor = tmiss.get("hurst_step_floor")
    kept = (sc.get("length_of_complete") or {}).get("median")
    dropped = (sc.get("length_of_incomplete") or {}).get("median")
    t = null.get("timing_ai_vs_null", {})
    tlm = null.get("timing_ai_vs_null_length_matched", {})
    tlmci = tlm.get("auc_ci") or {}
    stc = null.get("structural_ai_vs_null", {})
    comp = null.get("null_planner_completeness", {})
    band = tlm.get("band") or [None, None]

    def _i(v):
        return int(v) if isinstance(v, (int, float)) else v

    # Two different n travel with this result and they are not interchangeable.
    # The published separation is fitted on the classifier's own complete cases
    # inside its step band; the missingness report counts the larger set that
    # merely clears the estimator floor. Attributing the second number to the
    # first was the reporting error the fifth external review caught, so the
    # published n is read from the agency report that produced the AUC and the
    # gap between the two sets is stated rather than left to the reader.
    fitted_ai = timing_fit.get("n_ai")
    fitted_sc = timing_fit.get("n_scripted")
    band_drop = None
    if isinstance(fitted_ai, int) and isinstance(ai.get("complete"), int):
        band_drop = ai["complete"] - fitted_ai
    fit_band = timing_fit.get("band") or [None, None]
    lines += [
        "The offline timing separation is published at n_ai / n_scripted of "
        f"{fitted_ai} / {fitted_sc}, and that {fitted_sc} "
        f"is not a random draw from the {sc.get('n')} scripted sessions. The timing "
        "classifier reads three features and drops any session missing one; the Hurst "
        f"exponent needs a long enough gap series, an estimator floor of {_i(floor)} "
        f"steps here. The {sc.get('complete')} scripted sessions that clear it are the "
        f"longest runs (median {_i(kept)} steps) against the dropped ones (median "
        f"{_i(dropped)}). On the agent arm {ai.get('complete')} of {ai.get('n')} "
        f"sessions clear the same floor, and the classifier's {fit_band[0]} to "
        f"{fit_band[1]} step band removes {band_drop} more, which is how the floor's "
        f"{ai.get('complete')} becomes the {fitted_ai} the model is fitted on. So the "
        "timing arm's negative class is the longest scripted variant, "
        "not scripted automation in general, and the separation is confounded with "
        "session length.",
        "",
        "A converse control removes both confounds. A non-LLM null-planner runs the "
        "fixed scripted vocabulary but makes one real API call between actions, so its "
        "inter-action timing is genuine API inference latency; its Hurst is computable "
        f"on {comp.get('complete')} of {comp.get('n')} sessions, and its lengths are "
        "sampled from the agent's own distribution. The agent is still separated from "
        f"it on timing: AUC {t.get('auc')} on the full range, and {tlm.get('auc')} "
        f"(95% CI [{tlmci.get('lo')}, {tlmci.get('hi')}], n_ai {tlm.get('n_ai')}) when "
        f"the agent is restricted to the null-planner's {band[0]} to {band[1]} step "
        f"range so the arms are length-matched. The structural channel separates them "
        f"at {stc.get('auc')}, from the fixed vocabulary as expected. The timing signal "
        "therefore survives length-matching and serving-matching.",
        "",
    ]

    # Multi-model converse (R11c): the single-model version of the control above
    # confounds a surviving residual with that one model's inference latency.
    # Widening it to several distinct API model families removes that confound.
    mmlm = (mm or {}).get("timing_ai_vs_null_length_matched") or {}
    mmci = mmlm.get("auc_ci") or {}
    mmmodels = (mm or {}).get("models") or []
    if mmlm.get("auc") is not None and mmmodels:
        # The family list, family count and size range are derived from the model
        # ids, not hardcoded: the ids are 7 slugs across 5 families, so calling
        # "7 families" was already wrong, and a regenerated model mix would strand
        # any fixed name list (RECH-PLAN-005).
        _fams = _model_families(mmmodels)
        _sizes = _model_size_range(mmmodels)
        _size_clause = f", {_sizes}" if _sizes else ""
        # Whether the multi-model figure sits above the single-model one is read,
        # not asserted.
        _mm_rel = _side(mmlm.get("auc"), tlm.get("auc"))
        _rel_word = {"above": "above", "below": "below", "at": "level with",
                     "beside": "beside"}[_mm_rel]
        lines += [
            "One confound remained in that control: it ran a single API model against "
            "the corpus's model mix, so a surviving residual could still be that one "
            "model's latency. A wider control removes it. The same null-planner run "
            f"across {len(mmmodels)} distinct API models spanning {len(_fams)} "
            f"families ({_english_join(_fams)}{_size_clause}), one model per session, still "
            "separates from "
            f"the agent on timing at {mmlm.get('auc')} (95% CI [{mmci.get('lo')}, "
            f"{mmci.get('hi')}], n_ai {mmlm.get('n_ai')} against {mmlm.get('n_null')} "
            f"null-planner sessions), {_rel_word} the single-model {tlm.get('auc')}, so a "
            "single serving model is ruled out as the source. What the control still "
            "does not reproduce, the corpus's exact serving conditions and a fixed "
            "prompt against a growing planning context, leaves the residual unidentified "
            "as agency rather than a remaining provenance difference.",
            "",
        ]
    else:
        lines += [
            "The residual, what a single API model against the corpus mix and a fixed "
            "prompt against a growing planning context do not reproduce, is not "
            "identified as agency rather than a remaining provenance difference.",
            "",
        ]
    lines += ["<!-- results:end -->"]
    return lines


def _ladder_block(ladder: dict | None) -> list[str]:
    lines = ["## PBQ1 adversarial ladder: does the timing signal survive a "
             "randomized script?", ""]
    lines += ["<!-- results:begin -->", ""]
    if not ladder:
        lines += ["_Ladder report absent on this host._", "",
                  "<!-- results:end -->"]
        return lines
    s0 = ladder.get("timing_ai_vs_s0", {})
    s1 = ladder.get("timing_ai_vs_s1", {})
    verdict = ladder.get("verdict", {})
    st0 = ladder.get("structural_ai_vs_s0", {})
    st1 = ladder.get("structural_ai_vs_s1", {})
    st2 = ladder.get("structural_ai_vs_s2", {})
    channel = ladder.get("structural_channel", {})
    adaptive = ladder.get("adaptive_structural", {})

    def _row(name: str, r: dict) -> str:
        ci = r.get("auc_ci") or {}
        return (f"| {name} | {_fmt(r.get('auc'))} | "
                f"[{_fmt(ci.get('lo'))}, {_fmt(ci.get('hi'))}] | "
                f"{_fmt(r.get('permutation_p'), 5)} | "
                f"{r.get('n_ai')}/{r.get('n_scripted')} |")

    lines += [
        "The classifier of the section above separates the agent from a "
        "**deterministic** script (S0). The question is whether that reads agency "
        "or the script's rigidity. This reruns the same frozen classifier against a "
        "**randomized** non-LLM script (S1: shuffled tool order and payloads, random "
        "retries, an exponential inter-step pause) that has no view of the detector. "
        "The AI arm is identical, so the S0 row reproduces the published figure and "
        "only S1 is new.",
        "",
        "| Arm | Timing-variance AUC | 95% CI | Permutation p | n (AI / scripted) |",
        "|---|---|---|---|---|",
        _row("AI vs S0 (deterministic)", s0),
        _row("AI vs S1 (randomized)", s1),
        "",
        str(verdict.get("reading") or ""),
        "",
        f"> The three timing estimators are defined on {s1.get('n_scripted')} randomized "
        "sessions, the subset long enough to carry them. This is one naive-randomized "
        "script, not the adaptive or stochastic rungs above it, and the point estimate "
        f"sits {_fmt(abs(verdict.get('erosion') or 0))} {_side(s1.get('auc'), s0.get('auc'))} the deterministic figure, so a "
        "rigidity component the interval does not resolve may remain.",
        "",
        "### The structural channel under the same control",
        "",
        "The structural set (payload entropy, phase coverage, tool-sequence entropy) "
        "separates the arms more strongly than timing, and the same S1 control barely "
        "moves it: S1 shuffles order and payload selection, while these estimators are "
        "order-independent, so the near-invariance is the expected asymmetry, not a "
        "second agency result.",
        "",
        "| Arm | Structural AUC | 95% CI | Permutation p | n (AI / scripted) |",
        "|---|---|---|---|---|",
        _row("AI vs S0 (deterministic)", st0),
        _row("AI vs S1 (randomized)", st1),
    ]
    if st2:
        lines.append(_row("AI vs S2 (adaptive)", st2))
    lines += [
        "",
        str(channel.get("reading") or ""),
    ]
    if adaptive:
        lines += [
            "",
            "### The adaptive rung (S2)",
            "",
            "S1 cannot properly control the structural channel: shuffling a fixed "
            "repertoire leaves order-independent statistics intact. S2 is the "
            "control that generates its structure, choosing each tool from the "
            "responses with no LLM. The AI arm is unchanged, so only S2 is new.",
            "",
            str(adaptive.get("reading") or ""),
        ]
        tc = adaptive.get("timing_consistency")
        if tc:
            lines += ["", f"> {tc}"]
    lines += [
        "",
        "<!-- results:end -->",
    ]
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="exit 1 if the generated block differs from the committed one")
    parser.add_argument("--stdout", action="store_true",
                        help="print the rendered file instead of writing it; used to "
                             "regenerate on the artifact host without touching its tree")
    parser.add_argument("--allow-partial", action="store_true",
                        help="write even though some artifacts are missing on this host")
    # `argv or sys.argv[1:]` would treat an explicit empty list as "no argv
    # given" and fall through to the process arguments, so main([]) under a test
    # runner parsed pytest's own flags.
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    # Refuse to publish a file that silently lost a section. Regenerating on a
    # host that holds only some of the artifacts drops the others: this ran once
    # on a dev box holding 3 of 7 and deleted 107 committed lines, including the
    # variance and latency results. An absent artifact is a reason to stop, not
    # a reason to emit "absent on this host" over a real published figure.
    missing = [p.name for p in (CALIBRATION, PBQ2, ATTRIBUTION, LATENCY,
                                EVASION, VARIANCE, DISCRIMINATION, H2_SCRIPTED,
                                AGENCY, LADDER, LOMO, HARNESS_B, EVASION_LADDER,
                                ADV_STUDY, H1_BASELINE, POWER, RAG_RETRIEVAL)
               if not p.exists()]
    # The operating-point report is resolved by glob, so it has no fixed path to
    # test. It governs the deployment section here and ten FigOp macros in
    # paper/generated/figures.tex, which makes it exactly as load-bearing as the
    # named artifacts and subject to the same refusal.
    if _latest_operating_point_path() is None:
        missing.append(OPERATING_POINT_GLOB)
    if missing and not (args.check or args.allow_partial):
        print("Refusing to write: artifacts missing on this host: "
              + ", ".join(missing)
              + "\nRun this where the artifacts live, copy them in, or pass "
                "--allow-partial if you really mean to drop those sections.")
        return 2

    rendered = render()
    if args.stdout:
        sys.stdout.write(rendered)
        return 0
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
        # The provenance header moves on every run by construction (timestamp,
        # build stamp, artifact digests), so the comparison starts at the first
        # section heading and answers "did a figure change", not "did time
        # pass". The heading is the sentinel because the file carries no
        # horizontal rule to split on: a rule written as three dashes is the
        # banned sequence in a document read as prose.
        def body(text: str) -> str:
            marker = "\n## "
            _, sep, rest = text.partition(marker)
            return marker + rest if sep else text

        if body(rendered).strip() != body(current).strip():
            print("RESULTS.md is stale: a published figure has changed.")
            return 1
        print("RESULTS.md matches the artifacts.")
        return 0

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(rendered, encoding="utf-8")
    try:
        shown = OUTPUT.relative_to(REPO_ROOT)
    except ValueError:  # OUTPUT redirected outside the repo, e.g. under test
        shown = OUTPUT
    print(f"Wrote {shown} ({len(rendered)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
