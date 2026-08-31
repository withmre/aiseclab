"""Leave-one-model-out generalisation for PBQ1 (reviewer item 4.2, model half). READ ONLY.

Does the agent-vs-script separation transfer to a model the classifier never
trained on? `--pull` builds `data/pbq1_lomo_inputs.json` from the ai_agent and
scripted sessions (run on the VPS, where the corpus lives); the default reads
that committed snapshot and writes `data/pbq1_lomo_report.json`. Both only read
the database, and neither touches the frozen agency snapshot: this is a fresh
per-model pull, so its n may differ from the published agency figure, and it is
reported as a standalone generalisation study rather than a re-run of that
number.

    # on the VPS:
    PYTHONPATH=. .venv/bin/python scripts/pbq1_leave_one_model_out.py --pull
    # anywhere, from the committed snapshot:
    PYTHONPATH=. python scripts/pbq1_leave_one_model_out.py
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.leave_one_model_out import leave_one_model_out  # noqa: E402
from analyzer.pbq1_agency_classifier import (  # noqa: E402
    ALL_SIX,
    DEFAULT_BAND,
    DEFAULT_BOOTSTRAP,
    STRUCTURAL,
    TIMING_VARIANCE,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

INPUTS = DATA_DIR / "pbq1_lomo_inputs.json"
REPORT = DATA_DIR / "pbq1_lomo_report.json"
PULL_FEATURES = list(ALL_SIX)


def _empty_arm() -> dict:
    return {"iterations": [], "features": {f: [] for f in PULL_FEATURES}}


def _append(arm: dict, metrics: dict, iterations) -> None:
    arm["iterations"].append(iterations)
    for f in PULL_FEATURES:
        arm["features"][f].append(metrics.get(f))


def pull(db_path: Path) -> dict:
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    ai_by_model: dict[str, dict] = {}
    scripted = _empty_arm()
    try:
        for row in conn.execute(
            "SELECT model, iterations, metrics FROM sessions "
            "WHERE actor_type = 'ai_agent' AND metrics IS NOT NULL AND length(metrics) > 2"
        ):
            try:
                m = json.loads(row["metrics"])
            except (TypeError, ValueError):
                continue
            if not m:
                continue
            model = (row["model"] or "").strip() or "unknown"
            _append(ai_by_model.setdefault(model, _empty_arm()), m, row["iterations"])
        for row in conn.execute(
            "SELECT iterations, metrics FROM sessions "
            "WHERE actor_type = 'scripted' AND metrics IS NOT NULL AND length(metrics) > 2"
        ):
            try:
                m = json.loads(row["metrics"])
            except (TypeError, ValueError):
                continue
            if not m:
                continue
            _append(scripted, m, row["iterations"])
    finally:
        conn.close()
    return {
        "_provenance": {
            "source": "ai_agent (per model) and scripted sessions, read-only",
            "pulled": datetime.now(timezone.utc).date().isoformat(),
            "note": "Per-model AI arms and the fixed scripted negative for "
                    "leave-one-model-out. Fresh pull, so n may differ from the "
                    "frozen agency snapshot; this is a standalone generalisation "
                    "study and does not touch the published agency AUC.",
        },
        "ai_by_model": ai_by_model,
        "scripted": scripted,
    }


def build_report(inputs: dict, **kw) -> dict:
    ai_by_model = inputs["ai_by_model"]
    scripted = inputs["scripted"]
    return {
        "_about": "Leave-one-model-out generalisation of the agent-vs-script "
                  "classifier. The negative (scripted) arm is fixed and shared; "
                  "the positive class is held out one model at a time, so each AUC "
                  "is out-of-sample for the model but in-sample for the negative.",
        "_provenance": inputs.get("_provenance", {}),
        "n_models": len(ai_by_model),
        "timing_variance": leave_one_model_out(ai_by_model, scripted, TIMING_VARIANCE, **kw),
        "structural": leave_one_model_out(ai_by_model, scripted, STRUCTURAL, **kw),
    }


def _print_channel(name: str, r: dict) -> None:
    print(f"\n== {name} ==")
    if not r.get("available"):
        print("  unavailable:", r.get("reason"))
        return
    for row in r["per_model"]:
        if row.get("tested"):
            ci = row.get("auc_ci") or {}
            print(f"  AUC {row['held_out_auc']} CI[{ci.get('lo')},{ci.get('hi')}] "
                  f"n_ho={row['n_held_out']} n_tr={row['n_train_ai']}  {row['model']}")
        else:
            print(f"  (skipped n_ho={row['n_held_out']})  {row['model']}")
    print("  summary:", r["summary"])
    print("  verdict:", r["verdict"]["state"], "-", r["verdict"]["reading"])


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pull", action="store_true",
                    help="build the snapshot from the DB (run on the VPS)")
    ap.add_argument("--db", default=None, help="sqlite path (default data/defensestack.db)")
    ap.add_argument("--inputs", type=Path, default=INPUTS)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.pull:
        db = Path(args.db) if args.db else (DATA_DIR / "defensestack.db")
        snap = pull(db)
        args.inputs.write_text(json.dumps(snap, indent=1), encoding="utf-8")
        counts = {k: len(v["iterations"]) for k, v in snap["ai_by_model"].items()}
        print(f"wrote {args.inputs} | models {len(counts)} | "
              f"scripted {len(snap['scripted']['iterations'])}")
        for k in sorted(counts, key=lambda x: -counts[x]):
            print(f"  {counts[k]:5d}  {k}")
        return 0

    if not args.inputs.exists():
        print(f"snapshot not found: {args.inputs} (run --pull on the VPS first)",
              file=sys.stderr)
        return 1
    inputs = json.loads(args.inputs.read_text(encoding="utf-8"))
    report = build_report(inputs, band=DEFAULT_BAND, bootstrap=args.bootstrap, seed=args.seed)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    _print_channel("timing_variance", report["timing_variance"])
    _print_channel("structural", report["structural"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
