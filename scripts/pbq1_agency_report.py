"""Build the PBQ1 agency-classifier report.

Follow-on to the H2 tier. H2 established that the *deployed composite score*
cannot separate the LLM agent from scripted automation (matched AUC 0.522, CI
[0.448, 0.5923]) while six individual features separate strongly. This asks
whether a classifier over those features separates the arms offline, and reports
the timing subset separately from the subset this scripted arm inflates.

Unlike the H1/H2 runners this has **no --pull stage**: it reads the already
committed `data/pbq1_h2_inputs.json`, so it reproduces anywhere with the repo
and never touches production. That is deliberate. The result is a re-analysis of
a frozen snapshot, not a new measurement, and it should stay checkable by anyone
holding the paper.

    PYTHONPATH=. python scripts/pbq1_agency_report.py
    PYTHONPATH=. python scripts/pbq1_agency_report.py --permutations 50   # quick
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_agency_classifier import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    DEFAULT_FOLDS,
    DEFAULT_PERMUTATIONS,
    DEFAULT_REPEATS,
    TIMING_VARIANCE,
    ablate,
    compare,
    load_arms,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

INPUTS = DATA_DIR / "pbq1_h2_inputs.json"
OUTPUT = DATA_DIR / "pbq1_agency_report.json"


def build_report(
    inputs_path: Path,
    *,
    folds: int,
    repeats: int,
    permutations: int,
    bootstrap: int,
    seed: int,
) -> dict:
    snapshot = load_arms(inputs_path)
    report = compare(
        snapshot,
        folds=folds,
        repeats=repeats,
        permutations=permutations,
        bootstrap=bootstrap,
        seed=seed,
    )
    # Two of the three timing features are one quantity written twice, so the
    # published area is open to the question of whether it depends on counting
    # one measurement twice. This answers it on the same fixed sample.
    report["timing_ablation"] = ablate(
        snapshot["ai"], snapshot["scripted"], TIMING_VARIANCE,
        folds=folds, bootstrap=bootstrap, seed=seed,
    )
    report["_about"] = (
        "PBQ1 agency classifier. Re-analysis of the frozen H2 snapshot: can a "
        "classifier over the separating features tell an LLM agent from scripted "
        "automation, where the deployed composite score cannot? Reports the "
        "timing-variance set separately from the structural set, "
        "which this deterministic scripted arm inflates."
    )
    report["_provenance"] = {
        "source": str(inputs_path.name),
        "upstream": "data/pbq1_h2_inputs.json, pulled 2026-08-07 from production sessions",
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "note": (
            "No database access and no new collection: a re-analysis of committed "
            "aggregate data. Standardisation is fit per training fold, and the "
            "permutation null retrains the whole cross-validation on shuffled "
            "labels rather than re-scoring a model fit on the true ones."
        ),
    }
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", type=Path, default=INPUTS)
    parser.add_argument("--out", type=Path, default=OUTPUT)
    parser.add_argument("--folds", type=int, default=DEFAULT_FOLDS)
    parser.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    parser.add_argument("--permutations", type=int, default=DEFAULT_PERMUTATIONS)
    parser.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = parser.parse_args(argv if argv is not None else sys.argv[1:])

    if not args.inputs.exists():
        print(f"inputs snapshot not found: {args.inputs}", file=sys.stderr)
        return 1

    report = build_report(
        args.inputs,
        folds=args.folds,
        repeats=args.repeats,
        permutations=args.permutations,
        bootstrap=args.bootstrap,
        seed=args.seed,
    )

    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=1, sort_keys=False)
        fh.write("\n")

    verdict = report["verdict"]
    print(f"wrote {args.out}")
    for name, res in report["results"].items():
        if res.get("available"):
            ci = res.get("auc_ci") or {}
            print(
                f"  {name:16s} AUC {res['auc']} "
                f"CI [{ci.get('lo')}, {ci.get('hi')}] "
                f"p {res.get('permutation_p')} "
                f"(n {res['n_ai']}/{res['n_scripted']})"
            )
        else:
            print(f"  {name:16s} unavailable: {res.get('reason')}")
    if verdict.get("degenerate_on_scripted_arm"):
        print(f"  constant on the scripted arm: {verdict['degenerate_on_scripted_arm']}")
    print()
    print(verdict["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
