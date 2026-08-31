#!/usr/bin/env python3
"""Turn operator verdicts on SOC decisions into PBQ2 ground-truth labels, and
report agent-vs-operator agreement (Cohen's kappa).

The SOC page lets an analyst mark each triage decision "agreed" or "overruled"
(soc_decisions.human_override). PBQ2 KPIs, however, are computed against
alert_queue.ground_truth, and the two were never connected: an operator could
review all day and the false-negative rate and kappa would not move, because the
review wrote to a column nothing measured. This script is that bridge.

Derivation of the ground truth for one reviewed decision:
    agent verdict  operator says   -> ground truth
    True_Positive  agreed          -> TP
    True_Positive  overruled       -> FP
    False_Positive agreed          -> FP
    False_Positive overruled       -> TP
    Requires_Human agreed/overruled-> skipped (an escalation is not a call the
                                       operator can simply confirm or flip)

Only decisions carrying an operator verdict are promoted; an existing
ground_truth label is not overwritten unless --force is given (the operator is
the higher authority, but silently rewriting labels would erase an earlier,
possibly more careful, annotation).

Cohen's kappa is computed on the reviewed TP/FP decisions between the agent's
verdict and the operator's implied truth. It is the agreement statistic PBQ2
targets (> 0.70); reported here with the n it rests on, because kappa on a
handful of labels is meaningless.

Dry-run by default. Pass --apply to write. Backup the DB first.

Usage:
    PYTHONPATH=. python scripts/promote_operator_labels.py
    PYTHONPATH=. python scripts/promote_operator_labels.py --apply
"""
from __future__ import annotations

import argparse
import sqlite3
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402

# (agent status, operator override) -> derived ground truth
_DERIVE = {
    ("True_Positive", "correct"): "TP",
    ("True_Positive", "wrong"): "FP",
    ("False_Positive", "correct"): "FP",
    ("False_Positive", "wrong"): "TP",
}


def _cohens_kappa(pairs: list[tuple[str, str]]) -> float | None:
    """Cohen's kappa for a list of (rater_a, rater_b) categorical labels."""
    n = len(pairs)
    if n == 0:
        return None
    labels = sorted({lab for pair in pairs for lab in pair})
    observed = sum(1 for a, b in pairs if a == b) / n
    count_a = Counter(a for a, _ in pairs)
    count_b = Counter(b for _, b in pairs)
    expected = sum((count_a[l] / n) * (count_b[l] / n) for l in labels)
    if expected >= 1.0:
        return 1.0  # both raters used a single label and agreed
    return (observed - expected) / (1 - expected)


def analyse() -> dict:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    try:
        reviewed = conn.execute(
            """
            SELECT id, alert_id, status, human_override
            FROM soc_decisions
            WHERE human_override IN ('correct', 'wrong')
              AND alert_id IS NOT NULL
            """
        ).fetchall()
        existing = {
            r["id"]: r["ground_truth"]
            for r in conn.execute(
                "SELECT id, ground_truth FROM alert_queue WHERE ground_truth IS NOT NULL"
            ).fetchall()
        }
    finally:
        conn.close()

    promotions: list[tuple[str, str]] = []   # (alert_id, ground_truth)
    kappa_pairs: list[tuple[str, str]] = []   # (agent_label, operator_truth)
    skipped_rh = 0
    for r in reviewed:
        derived = _DERIVE.get((r["status"], r["human_override"]))
        if derived is None:
            skipped_rh += 1  # Requires_Human or an unexpected status
            continue
        agent_label = "TP" if r["status"] == "True_Positive" else "FP"
        kappa_pairs.append((agent_label, derived))
        promotions.append((str(r["alert_id"]), derived))

    kappa = _cohens_kappa(kappa_pairs)
    return {
        "reviewed": len(reviewed),
        "skipped_requires_human": skipped_rh,
        "promotions": promotions,
        "existing_labels": len(existing),
        "kappa": kappa,
        "kappa_n": len(kappa_pairs),
        "agent_vs_operator": {
            "agree": sum(1 for a, b in kappa_pairs if a == b),
            "disagree": sum(1 for a, b in kappa_pairs if a != b),
        },
    }


def apply(promotions: list[tuple[str, str]], force: bool) -> int:
    conn = sqlite3.connect(str(DB_PATH))
    try:
        clause = "" if force else " AND ground_truth IS NULL"
        written = 0
        for alert_id, truth in promotions:
            cur = conn.execute(
                f"UPDATE alert_queue SET ground_truth = ? WHERE id = ?{clause}",
                (truth, alert_id),
            )
            written += cur.rowcount
        conn.commit()
        return written
    finally:
        conn.close()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--apply", action="store_true", help="persist labels (default: dry-run)")
    ap.add_argument("--force", action="store_true", help="overwrite existing ground_truth labels")
    args = ap.parse_args()

    rep = analyse()
    print(f"Operator-reviewed decisions : {rep['reviewed']}")
    print(f"  promotable (TP/FP)        : {len(rep['promotions'])}")
    print(f"  skipped (Requires_Human)  : {rep['skipped_requires_human']}")
    print(f"Existing ground-truth labels: {rep['existing_labels']}")
    if rep["kappa"] is not None:
        av = rep["agent_vs_operator"]
        print(f"\nAgent vs operator agreement (n={rep['kappa_n']}): "
              f"{av['agree']} agree, {av['disagree']} disagree")
        print(f"Cohen's kappa: {rep['kappa']:.3f}  (PBQ2 target > 0.70)")
        if rep["kappa_n"] < 30:
            print("  Note: kappa on fewer than 30 pairs is not yet reliable.")
    else:
        print("\nNo operator verdicts on TP/FP decisions yet. "
              "Use the verdict buttons on the SOC page to create some.")

    if not rep["promotions"]:
        return 0
    if not args.apply:
        print("\nDry-run. Re-run with --apply to write these ground-truth labels.")
        return 0

    written = apply(rep["promotions"], args.force)
    print(f"\nApplied: {written} ground-truth label(s) written"
          f"{' (existing overwritten)' if args.force else ' (existing preserved)'}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
