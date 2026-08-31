#!/usr/bin/env python3
"""Export the (X, y) matrix calibration actually consumes, as a release artifact.

The corpus is unusually easy to release: `PRAGMA table_info(sessions)` shows no
IP, cookie, user-agent or payload column, only numeric behavioural keys. But
exporting the `sessions` table alone would not reproduce the published AUC,
because `load_dataset` assembles X from three sources: pre-computed IOC JSONs in
`data/`, raw session JSONLs in `logs/sessions/`, and the `sessions` and
`external_ai_profiles` tables. Anyone rebuilding the figure from `sessions`
would get a different corpus and no way to tell why.

This exports what the loader returns, one row per sample, with the label and the
origin tag that separates an observed human from a synthetic seed. That
distinction is the single most important column in the file: the published AUC
is measured against seeds, and a reader who cannot see that cannot judge it.

Usage:
    python -m scripts.export_pbq1_dataset
    python -m scripts.export_pbq1_dataset --out results/pbq1_dataset.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.score_calibration import (  # noqa: E402
    METRIC_KEYS,
    ORIGIN_AI,
    ORIGIN_HUMAN_REAL,
    ORIGIN_HUMAN_SYNTHETIC,
    load_dataset,
)
from project_paths import SESSIONS_DIR  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent


def build_rows(sessions_dir: Path) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    dataset = load_dataset(sessions_dir)
    X, y = dataset
    origins = getattr(dataset, "origins", [None] * len(y))
    run_keys = getattr(dataset, "run_keys", [None] * len(y))
    sources = getattr(dataset, "sources", [""] * len(y))

    rows: list[dict[str, Any]] = []
    observed = Counter()
    distinct: dict[str, set[float]] = {key: set() for key in METRIC_KEYS}
    for index, (features, label) in enumerate(zip(X, y)):
        origin = origins[index] if index < len(origins) else None
        row: dict[str, Any] = {
            "sample_id": index,
            "label": int(label),
            "origin": origin,
            # The run this sample came from and the door it arrived through. A
            # reader can verify sample independence from the file instead of
            # taking the row count on trust: the same run used to enter up to
            # three times with scores differing by as much as 35 points.
            "run_key": run_keys[index] if index < len(run_keys) else None,
            "source": sources[index] if index < len(sources) else "",
        }
        for key in METRIC_KEYS:
            value = features.get(key)
            row[key] = value if isinstance(value, (int, float)) and not isinstance(value, bool) else ""
            if row[key] != "":
                observed[key] += 1
                # Bounded so a high-cardinality float column cannot grow this
                # without limit; two distinct values is all the test needs.
                if len(distinct[key]) < 2:
                    distinct[key].add(float(row[key]))
        rows.append(row)

    n_ai = sum(1 for label in y if label == 1)
    n_real = sum(1 for o in origins if o == ORIGIN_HUMAN_REAL)
    n_synth = sum(1 for o in origins if o == ORIGIN_HUMAN_SYNTHETIC)
    keyed = [r["run_key"] for r in rows if r["run_key"]]
    summary = {
        "samples": len(rows),
        # A sample count is only a sample size if the samples are independent.
        # Before de-duplication production reported 6,405 positives over roughly
        # 1,757 distinct runs, so every interval derived from that n was too
        # narrow. These two numbers must agree, or the gap must be explained.
        "distinct_runs": len(set(keyed)),
        "samples_without_a_run_key": len(rows) - len(keyed),
        "positives_ai": n_ai,
        "negatives_total": len(rows) - n_ai,
        "negatives_real_human": n_real,
        "negatives_synthetic_seed": n_synth,
        "imbalance_ratio": round(n_ai / max(1, len(rows) - n_ai), 2),
        "feature_columns": len(METRIC_KEYS),
        # A column present on zero samples is not a feature, it is a schema
        # entry. Naming them here stops a reader counting 42 features when the
        # corpus only ever observed a fraction of them.
        "features_never_observed": sorted(k for k in METRIC_KEYS if observed[k] == 0),
        # And a column present on thousands of samples with one distinct value
        # is exactly as dead, while looking alive to any coverage count. The
        # five ja4_* keys are the case: present on 5,996 production samples,
        # every one of them 0, because the attacker reaches the honeypot over a
        # Docker bridge and no TLS ClientHello is ever seen. Zero variance means
        # zero discriminative power, so these must be reported apart from the
        # features that actually vary.
        "features_constant": sorted(
            k for k in METRIC_KEYS if observed[k] > 0 and len(distinct[k]) < 2
        ),
        "feature_coverage": {k: observed[k] for k in METRIC_KEYS if observed[k]},
    }
    return rows, summary


def write_csv(rows: list[dict[str, Any]], out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["sample_id", "label", "origin", "run_key", "source", *METRIC_KEYS]
    with out.open("w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sessions-dir", type=Path, default=SESSIONS_DIR)
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "results" / "pbq1_dataset.csv")
    parser.add_argument("--summary-out", type=Path, default=None)
    args = parser.parse_args(argv)

    rows, summary = build_rows(args.sessions_dir)
    write_csv(rows, args.out)
    summary_path = args.summary_out or args.out.with_suffix(".summary.json")
    summary_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"{summary['samples']} samples -> {args.out}")
    print(f"  AI {summary['positives_ai']} / human {summary['negatives_total']}"
          f" ({summary['negatives_real_human']} real, "
          f"{summary['negatives_synthetic_seed']} synthetic)")
    print(f"  imbalance {summary['imbalance_ratio']}:1")
    never = summary["features_never_observed"]
    if never:
        print(f"  never observed on any sample ({len(never)}): {', '.join(never[:6])}"
              + (" ..." if len(never) > 6 else ""))
    constant = summary["features_constant"]
    if constant:
        print(f"  present but constant, zero discriminative power ({len(constant)}): "
              f"{', '.join(constant[:6])}" + (" ..." if len(constant) > 6 else ""))
    print(f"  summary -> {summary_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
