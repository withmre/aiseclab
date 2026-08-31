"""Build the pseudo-replication report from the committed harness_b snapshots.

Reads two committed snapshots written by `run_harness_b.py`, one per local model,
and writes `data/pbq1_harness_b_report.json`: each model as a second harness
against a target-matched scripted arm, plus a pooled estimate over the union of
the agent sessions. The structural channel carries the verdict. Reproducible
anywhere from the committed snapshots.

    PYTHONPATH=. python scripts/pbq1_harness_b_report.py

The two models are two independently built ReAct agents over two local models of
different sizes (Dolphin 8B and Gemma 12B). Running a second, larger model is the
"more precision" control: it tests whether the separation the first local model
showed is a property of local-model agency in general or of that one model, and
pooling both tightens the estimate.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.harness_replication import build_pseudo_replication_report  # noqa: E402
from analyzer.pbq1_agency_classifier import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    DEFAULT_FOLDS,
    DEFAULT_PERMUTATIONS,
    DEFAULT_REPEATS,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

# Stable slugs: the macro and RESULTS emitters read models by these keys.
DOLPHIN = DATA_DIR / "pbq1_harness_b_inputs.json"
GEMMA = DATA_DIR / "pbq1_harness_b_gemma_inputs.json"
API = DATA_DIR / "pbq1_harness_b_api_inputs.json"
REPORT = DATA_DIR / "pbq1_harness_b_report.json"

MODELS = [
    ("dolphin8b", "Dolphin 3 (8B)", DOLPHIN),
    ("gemma12b", "Gemma (12B, abliterated)", GEMMA),
    ("api_gpt4omini", "GPT-4o-mini (API-served)", API),
]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dolphin", type=Path, default=DOLPHIN)
    ap.add_argument("--gemma", type=Path, default=GEMMA)
    ap.add_argument("--api", type=Path, default=API)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--folds", type=int, default=DEFAULT_FOLDS)
    ap.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    ap.add_argument("--permutations", type=int, default=DEFAULT_PERMUTATIONS)
    ap.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    paths = {"dolphin8b": args.dolphin, "gemma12b": args.gemma,
             "api_gpt4omini": args.api}
    models: dict[str, dict] = {}
    for slug, label, _default in MODELS:
        path = paths[slug]
        if not path.exists():
            print(f"snapshot not found: {path} (run scripts/run_harness_b.py first)",
                  file=sys.stderr)
            return 1
        models[slug] = {"label": label,
                        "inputs": json.loads(path.read_text(encoding="utf-8"))}

    report = build_pseudo_replication_report(
        models, folds=args.folds, repeats=args.repeats,
        permutations=args.permutations, bootstrap=args.bootstrap, seed=args.seed)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")

    print("wrote", args.out)
    for slug, block in report["models"].items():
        st = block["structural"]
        ci = st["auc_ci"]
        print(f"  {block['label']:26s} structural AUC {st['auc']} "
              f"CI [{ci['lo']}, {ci['hi']}] p {st['permutation_p']} "
              f"(n {st['n_ai']}/{st['n_scripted']}) -> {block['verdict']['state']}")
    pst = report["pooled"]["structural"]
    pci = pst["auc_ci"]
    print(f"  {'POOLED':26s} structural AUC {pst['auc']} "
          f"CI [{pci['lo']}, {pci['hi']}] p {pst['permutation_p']} "
          f"(n {pst['n_ai']}/{pst['n_scripted']})")
    print()
    print("all_replicate:", report["all_replicate"])
    print(report["combined_reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
