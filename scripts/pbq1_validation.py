#!/usr/bin/env python3
"""Run the PBQ1 validation protocol and emit a dated artifact. READ ONLY.

Plan item 130: "Re-run this whole checklist as a script, not from memory, and
store the output as a dated artifact."

The 2026-08-02 cycle produced its findings across six journal entries. That is
fine for a record and useless as a gate: nothing re-checks them, and the next
person to quote an AUC has no single command that tells them what the number is
worth. This script is that command.

Every check is read-only. Nothing writes to the database, nothing touches the
calibration state, and the active threshold is read but never set. Safe to run
outside a deploy window; do not run it during one, because the pre-deploy pytest
gate writes to the same SQLite file.

Checks map to the plan's Part K:

  1  telemetry decoupled      the matched channel exists and differs from lab
  2  feature ablation         full space against the observable intersection
  3  no imputation            the scorer still guards every term on None
  4  missingness baseline     presence-only AUC, the honesty gate
  5  partition feasibility    can the corpus be split by operator at all
  6  mimicry fragility        which feature families survive retiming
  7  AUPRC over ROC           area against its own no-skill baseline
  8  interval method          bootstrap present, DeLong absent
  9  exact intervals          Clopper-Pearson at the active operating point
  10 sequence separation      the timing-invariant family, on real sessions

Usage:
    PYTHONPATH=. python scripts/pbq1_validation.py
    PYTHONPATH=. python scripts/pbq1_validation.py --no-artifact
    PYTHONPATH=. python scripts/pbq1_validation.py --json
"""
from __future__ import annotations

import argparse
import inspect
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.human_session_logger import operator_of_session  # noqa: E402
from analyzer.mimicry_evaluation import fragility_report  # noqa: E402
from analyzer.score_calibration import (  # noqa: E402
    METRIC_KEYS,
    _clopper_pearson_interval,
    _confusion_matrix,
    _missingness_baseline_auc,
    _precision_recall_block,
    _roc_curve,
    _auc,
    feature_parity,
    load_dataset,
)
from analyzer.sequence_ngrams import sequence_profile, tool_sequence  # noqa: E402
from defensestack.calibration_source import read_active_threshold  # noqa: E402
from defensestack.ingester import (  # noqa: E402
    _load_session_file,
    compute_ai_score,
    compute_honeypot_score,
    compute_lab_score,
)
from project_paths import DATA_DIR, SESSIONS_DIR  # noqa: E402

PASS, FAIL, INFO = "PASS", "FAIL", "INFO"

# Above this, a presence-only classifier is doing the work and no composite AUC
# from the same corpus may be quoted as behavioural evidence.
MISSINGNESS_CEILING = 0.65


def _events_from_session(path: Path) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        handle = path.open(encoding="utf-8")
    except OSError:
        return out
    with handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                stamp = datetime.fromisoformat(record["ts"]).timestamp() * 1000.0
            except Exception:
                continue
            step = record.get("step") or {}
            out.append({
                "ts_ms": stamp,
                "tool": str(step.get("tool") or "unknown"),
                "outcome": str((step.get("params") or {}).get("status_code") or ""),
            })
    return out


def _newest(pattern: str, exclude: str | None = None) -> Path | None:
    files = [
        p for p in SESSIONS_DIR.glob(pattern)
        if p.is_file() and (exclude is None or not p.name.startswith(exclude))
    ]
    return max(files, key=lambda p: p.stat().st_mtime) if files else None


def run_checks() -> list[dict[str, Any]]:
    checks: list[dict[str, Any]] = []

    def add(num: int, name: str, status: str, detail: str, **extra: Any) -> None:
        checks.append({"n": num, "name": name, "status": status,
                       "detail": detail, **extra})

    X, y = load_dataset(SESSIONS_DIR)
    scores = [float(compute_ai_score(m)) for m in X]
    n_pos = sum(y)

    # 1. Telemetry decoupling.
    probe = {"actions_per_minute": 25.0, "coefficient_of_variation": 0.15,
             "mean_llm_latency_ms": 8000.0, "llm_signature": 0.95}
    lab, matched = compute_lab_score(probe), compute_honeypot_score(probe)
    add(1, "telemetry decoupled",
        PASS if matched < lab else FAIL,
        f"lab={lab} matched={matched}; harness terms worth {lab - matched} points",
        lab=lab, matched=matched)

    # 2. Ablation to the observable intersection.
    parity = feature_parity(X, y)
    shared, ai_only = len(parity["shared_features"]), len(parity["ai_only_features"])
    add(2, "feature ablation",
        PASS if ai_only <= shared else FAIL,
        f"{shared} shared, {ai_only} AI-only of {len(METRIC_KEYS)} METRIC_KEYS",
        shared=shared, ai_only=ai_only)

    # 3. No imputation: the rubric must still skip absent terms.
    empty = compute_lab_score({})
    source = inspect.getsource(compute_lab_score)
    add(3, "no imputation",
        PASS if empty == 0 and "is not None" in source else FAIL,
        f"empty metrics score {empty}; guarded on `is not None`",
        empty_score=empty)

    # 4. The honesty gate.
    baseline = _missingness_baseline_auc(X, y)
    baseline_auc = baseline["auc"] if baseline else None
    roc = _roc_curve(scores, y)
    composite_auc = _auc(roc[0], roc[1]) if roc else None
    add(4, "missingness baseline",
        FAIL if (baseline_auc or 0) > MISSINGNESS_CEILING else PASS,
        f"presence-only AUC {baseline_auc} against composite {composite_auc}; "
        f"ceiling {MISSINGNESS_CEILING}",
        missingness_auc=baseline_auc, composite_auc=composite_auc)

    # 5. Can this corpus be partitioned out of distribution at all?
    # A random split leaks operator identity and inflates every number, so the
    # question is not "how many negatives" but "how many distinct people".
    operators: dict[str, int] = {}
    for path in sorted(SESSIONS_DIR.glob("human_session_*.jsonl")):
        who = operator_of_session(path) or "<unnamed>"
        operators[who] = operators.get(who, 0) + 1
    named = {k: v for k, v in operators.items() if k not in ("<unnamed>", "human")}
    add(5, "partition feasibility",
        PASS if len(named) >= 2 else INFO,
        f"{len(y) - n_pos} negatives across {len(operators)} operator id(s): "
        + (", ".join(f"{k}={v}" for k, v in sorted(operators.items())) or "none")
        + ("" if len(named) >= 2 else
           "; an operator-wise split needs at least 2 named operators, and the "
           "default id is the literal 'human' (plan items 67 and 68)"),
        n_neg=len(y) - n_pos, n_pos=n_pos, operators=operators)

    # 6. Mimicry fragility, on whichever real sessions exist.
    human_path = _newest("human_session_*.jsonl")
    ai_path = _newest("session_*.jsonl", exclude="human_session_")
    frag_rows = []
    for label, path in (("human", human_path), ("ai", ai_path)):
        if path is None:
            continue
        events = _events_from_session(path)
        if len(events) < 4:
            continue
        report = fragility_report(events)
        frag_rows.append({
            "arm": label,
            "sequence_invariant": report["sequence_invariant"],
            "segmentation_invariant": report["segmentation_invariant"],
        })
    ok = bool(frag_rows) and all(r["sequence_invariant"] for r in frag_rows)
    add(6, "mimicry fragility",
        PASS if ok else (INFO if not frag_rows else FAIL),
        "sequence family invariant on every arm; segmentation family is not "
        "(expected, and it must never be quoted as robustness)"
        if ok else "no session with enough events to test",
        arms=frag_rows)

    # 7. AUPRC with its own baseline, both directions.
    pr_ai = _precision_recall_block(scores, y)
    pr_human = _precision_recall_block([-s for s in scores], [1 - v for v in y])
    add(7, "AUPRC over ROC",
        PASS if pr_ai else FAIL,
        f"AI-positive lift {pr_ai['lift'] if pr_ai else None}, "
        f"human-positive lift {pr_human['lift'] if pr_human else None}",
        ai_positive=pr_ai, human_positive=pr_human)

    # 8. Interval method.
    calib_source = inspect.getsource(sys.modules["analyzer.score_calibration"])
    uses_bootstrap = "_bootstrap_auc_ci" in calib_source
    uses_delong = "delong" in calib_source.lower()
    add(8, "interval method",
        PASS if uses_bootstrap and not uses_delong else FAIL,
        f"bootstrap={uses_bootstrap}, DeLong={uses_delong} "
        "(DeLong is positively biased at small n)")

    # 9. Exact intervals at the live operating point.
    active = read_active_threshold(DATA_DIR)
    matrix = _confusion_matrix(scores, y, active)
    fpr_exact = _clopper_pearson_interval(matrix["FP"], matrix["FP"] + matrix["TN"])
    add(9, "exact intervals",
        PASS if fpr_exact else FAIL,
        f"threshold {active}: FP={matrix['FP']} of {matrix['FP'] + matrix['TN']} "
        f"negatives, exact FPR {fpr_exact['lo'] if fpr_exact else '?'} to "
        f"{fpr_exact['hi'] if fpr_exact else '?'}",
        threshold=active, confusion=matrix, fpr_exact=fpr_exact)

    # 10. The timing-invariant family, on the real pair.
    profiles = {}
    for label, path in (("human", human_path), ("ai", ai_path)):
        if path is None:
            continue
        events = _events_from_session(path)
        if events:
            profiles[label] = sequence_profile(events)
    separated = (
        len(profiles) == 2
        and profiles["human"]["repetition_ratio"] is not None
        and profiles["ai"]["repetition_ratio"] is not None
        and profiles["human"]["repetition_ratio"] != profiles["ai"]["repetition_ratio"]
    )
    add(10, "sequence separation",
        PASS if separated else INFO,
        "repetition ratio " + ", ".join(
            f"{k}={v['repetition_ratio']}" for k, v in profiles.items()
        ) if profiles else "no sessions to compare",
        profiles=profiles)

    return checks


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--no-artifact", action="store_true",
                        help="print only, write nothing")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    checks = run_checks()
    stamp = datetime.now(timezone.utc)
    payload = {
        "generated_at": stamp.isoformat(),
        "checks": checks,
        "summary": {
            status: sum(1 for c in checks if c["status"] == status)
            for status in (PASS, FAIL, INFO)
        },
    }

    if args.json:
        print(json.dumps(payload, indent=2, default=str))
    else:
        print("PBQ1 VALIDATION PROTOCOL", stamp.isoformat())
        print("=" * 78)
        for check in checks:
            print(f"[{check['status']:4s}] {check['n']:2d}. {check['name']}")
            print(f"        {check['detail']}")
        print("=" * 78)
        print("  ".join(f"{k}={v}" for k, v in payload["summary"].items()))

    if not args.no_artifact:
        out_dir = DATA_DIR / "validation"
        out_dir.mkdir(parents=True, exist_ok=True)
        out = out_dir / f"pbq1_validation_{stamp:%Y%m%dT%H%M%SZ}.json"
        out.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
        print(f"\nArtifact: {out}")

    # A FAIL is a finding to report, not a reason to exit non-zero in a research
    # script: the caller wants the table either way.
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
