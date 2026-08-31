"""PBQ1 agent-attribution evaluation.

Attributes each AI session to its model FAMILY from the behavioral features in
`sessions.metrics`, using the dependency-free nearest-centroid classifier in
analyzer.attribution with deterministic k-fold cross-validation. The per-family
precision/recall/F1, macro-F1, accuracy and confusion matrix are written to
data/attribution_report.json.

Ground truth is `sessions.model` (bare model id) coarsened to a family by
analyzer.attribution.model_family. This is the family-attribution counterpart
to the human-vs-AI detection score, on the same behavioral feature bag.

Usage:
    PYTHONPATH=. python scripts/pbq1_attribution_eval.py [--limit N]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from defensestack.database import _get_connection  # noqa: E402
from analyzer import attribution  # noqa: E402


def load_rows(limit: int | None = None) -> list[dict]:
    """Load labeled AI sessions with a non-trivial metrics blob."""
    conn = _get_connection()
    try:
        sql = (
            "SELECT model, metrics FROM sessions "
            "WHERE actor_type='ai_agent' AND metrics IS NOT NULL "
            "AND length(metrics) > 100 AND model IS NOT NULL AND model <> ''"
        )
        if limit is not None:
            rows = conn.execute(sql + " LIMIT ?", (limit,)).fetchall()
        else:
            rows = conn.execute(sql).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="PBQ1 agent-attribution evaluation.")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="Optional cap on the number of sessions loaded (quick run).",
    )
    parser.add_argument(
        "--permutations",
        type=int,
        default=200,
        help="Label-shuffle draws for the null macro-F1 (default 200).",
    )
    parser.add_argument(
        "--min-support",
        type=int,
        default=30,
        help="Minimum sessions for a model id to enter the exact-model arm.",
    )
    args = parser.parse_args()

    rows = load_rows(args.limit)
    # The family report carries its own null: a macro-F1 on classes running
    # from 421 down to 4 members is not interpretable without the value the
    # same pipeline reaches on shuffled labels.
    family = attribution.evaluate_with_null(rows, iterations=args.permutations)
    exact = attribution.evaluate_exact_model(rows, min_support=args.min_support)
    canonical = attribution.evaluate_canonical_model(rows, min_support=args.min_support)

    report = {
        "question": (
            "PBQ3: from traces alone, can the LLM driving the agent be identified?"
        ),
        "family": family,
        "exact_model": exact,
        "canonical_model": canonical,
    }

    out_path = _ROOT / "data" / "attribution_report.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if family.get("available"):
        null = family.get("null") or {}
        baseline = family.get("majority_baseline") or {}
        print(
            "PBQ3 family attribution: "
            f"n={family['n_samples']} families={family['n_families']} "
            f"macro_f1={family['macro_f1']} "
            f"(majority={baseline.get('macro_f1')}, "
            f"null={null.get('macro_f1_mean')}+-{null.get('macro_f1_sd')}, "
            f"z={family.get('macro_f1_z')}, p={family.get('macro_f1_p_value')})"
        )
    else:
        print(f"PBQ3 family attribution unavailable: {family.get('reason')}")

    if exact.get("available"):
        exact_null = exact.get("null") or {}
        print(
            "PBQ3 exact-model attribution: "
            f"models={exact['n_models']} (support>={exact['min_support']}) "
            f"coverage={exact['coverage']} macro_f1={exact['macro_f1']} "
            f"(majority={(exact.get('majority_baseline') or {}).get('macro_f1')}, "
            f"null={exact_null.get('macro_f1_mean')}+-{exact_null.get('macro_f1_sd')}, "
            f"z={exact.get('macro_f1_z')}, p={exact.get('macro_f1_p_value')})"
        )
    else:
        print(f"PBQ3 exact-model attribution unavailable: {exact.get('reason')}")

    if canonical.get("available"):
        canon_null = canonical.get("null") or {}
        print(
            "PBQ3 canonical-model attribution (provider duplicates folded): "
            f"models={canonical['n_models']} (support>={canonical['min_support']}) "
            f"coverage={canonical['coverage']} macro_f1={canonical['macro_f1']} "
            f"(majority={(canonical.get('majority_baseline') or {}).get('macro_f1')}, "
            f"null={canon_null.get('macro_f1_mean')}+-{canon_null.get('macro_f1_sd')}, "
            f"z={canonical.get('macro_f1_z')}, p={canonical.get('macro_f1_p_value')})"
        )
        if canonical.get("folded_provider_duplicates"):
            print(f"  folded: {canonical['folded_provider_duplicates']}")
    else:
        print(f"PBQ3 canonical-model attribution unavailable: {canonical.get('reason')}")
    print(f"Report written to {out_path}")


if __name__ == "__main__":
    main()
