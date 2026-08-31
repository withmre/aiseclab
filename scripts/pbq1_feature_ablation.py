#!/usr/bin/env python3
"""PBQ1 restricted-feature ablation: how much separation is missingness?

`compute_lab_score` is additive and every term is guarded by `if x is not None`,
so a feature the recording path never emitted contributes zero rather than being
imputed. AI sessions carry 51 metric keys, the synthetic human baseline 12, and
the real human sessions 3. Most of the scored feature space is therefore
structurally unavailable to the negative class, and part of the published
class separation is a property of *which pipeline wrote the record* rather than
of behaviour. That is the strongest objection a reviewer can raise against PBQ1,
so the project measures it and publishes the number.

The script scores the exact dataset calibration consumes
(`analyzer.score_calibration.load_dataset`) twice: once over the full feature
space, once restricted to the keys both classes actually observe. It then adds a
missingness-only baseline that predicts "AI" from the bare presence of a
`ptes_*` key. That baseline is expected to be near-perfect: that is the point.

Read-only by construction. The measured database is opened through a `mode=ro`
URI, and the `init_db()` that `defensestack.ingester` runs at import time is
pointed at an in-memory scratch database, so this script cannot create, migrate
or write a table in the database it measures.

Usage:
    PYTHONPATH=. python scripts/pbq1_feature_ablation.py
    python scripts/pbq1_feature_ablation.py --db /path/to/defensestack.db
    python scripts/pbq1_feature_ablation.py --no-artifact
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import statistics
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Sequence

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from project_paths import DATA_DIR, SESSIONS_DIR  # noqa: E402

# Resolved before any defensestack import, because importing the scorer
# reassigns AISEC_DB_PATH for the duration of that import (see _scratch_db_env).
_DEFAULT_DB = Path(os.getenv("AISEC_DB_PATH") or (DATA_DIR / "defensestack.db"))

# Bumped whenever the artifact layout changes, so a consumer can tell two runs
# apart by shape and not only by date.
SCHEMA_VERSION = 1

# A record is predicted "AI" by the missingness baseline when it carries any key
# with this prefix. Nothing about the value is read: presence is the whole
# classifier.
MISSINGNESS_MARKER_PREFIX = "ptes_"

# The `length(metrics) > 100` predicate score_calibration.load_dataset used to
# apply. It no longer does: the loader now counts METRIC_KEYS, because this byte
# test dropped every real human session (a 3-key metrics blob is 96 bytes) while
# never excluding anything else. Kept as a diagnostic so a report can still say
# how many rows the old predicate discarded, which is the number that explains
# every "0 real human sessions" line in the archived calibration reports.
LEGACY_MIN_METRICS_BLOB_BYTES = 100
MIN_METRICS_BLOB_BYTES = LEGACY_MIN_METRICS_BLOB_BYTES

_SCORER: Callable[..., int] | None = None
_LOAD_DATASET: Callable[..., Any] | None = None


@contextmanager
def _scratch_db_env() -> Iterator[None]:
    """Point AISEC_DB_PATH at an in-memory database for the enclosed import.

    `defensestack.ingester` calls `init_db()` at import, which issues CREATE
    TABLE / ALTER TABLE against whatever AISEC_DB_PATH resolves to. An ablation
    must never migrate the schema of the database it is measuring, so the import
    is done against `:memory:` and the previous value is restored afterwards.
    Harmless under pytest, where conftest has already imported the database
    module and frozen its path to the isolated test DB.
    """
    previous = os.environ.get("AISEC_DB_PATH")
    os.environ["AISEC_DB_PATH"] = ":memory:"
    try:
        yield
    finally:
        if previous is None:
            os.environ.pop("AISEC_DB_PATH", None)
        else:
            os.environ["AISEC_DB_PATH"] = previous


def scorer() -> Callable[..., int]:
    """The production scorer, imported lazily behind the scratch-DB guard."""
    global _SCORER
    if _SCORER is None:
        with _scratch_db_env():
            from defensestack.ingester import compute_lab_score
        _SCORER = compute_lab_score
    return _SCORER


def dataset_loader() -> Callable[..., Any]:
    """`score_calibration.load_dataset`, so the ablation cannot drift from what
    calibration actually scores."""
    global _LOAD_DATASET
    if _LOAD_DATASET is None:
        with _scratch_db_env():
            from analyzer.score_calibration import load_dataset
        _LOAD_DATASET = load_dataset
    return _LOAD_DATASET


def open_readonly(db_path: Path) -> sqlite3.Connection:
    """Open `db_path` through a `mode=ro` URI: SQLite refuses every write."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=30)
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def readonly_dataset_db(db_path: Path) -> Iterator[None]:
    """Route every load_dataset database read through a read-only connection.

    load_dataset resolves `_get_connection` from the database module at call
    time, so swapping the module attribute is enough. The replacement ignores
    AISEC_DB_PATH and targets the database named on the command line.
    """
    with _scratch_db_env():
        from defensestack import database

    original = database._get_connection
    database._get_connection = lambda: open_readonly(db_path)  # type: ignore[assignment]
    try:
        yield
    finally:
        database._get_connection = original  # type: ignore[assignment]


def observable_keys(records: Iterable[dict[str, Any]]) -> set[str]:
    """Keys carrying a non-null value on at least one record of the group.

    Null counts as unobserved on purpose: a key written as `null` by an ETL that
    had nothing to put in it is exactly as unavailable to the scorer as a key
    that was never written at all.
    """
    keys: set[str] = set()
    for record in records:
        for key, value in record.items():
            if value is not None:
                keys.add(key)
    return keys


def restrict(record: dict[str, Any], keys: set[str] | None) -> dict[str, Any]:
    """Copy of `record` limited to `keys` (or a plain copy when keys is None)."""
    if keys is None:
        return dict(record)
    return {k: v for k, v in record.items() if k in keys}


def score_records(
    records: Sequence[dict[str, Any]], keys: set[str] | None = None
) -> list[int]:
    """Score every record with the repo's own scorer over the given key space.

    `restrict` hands the scorer a copy, so the loaded dataset stays exactly as
    read. (The scorer no longer mutates its input at all since ml_probability
    was removed as leakage, but the copy is kept as a defensive invariant.)
    """
    compute = scorer()
    return [compute(restrict(record, keys)) for record in records]


def distribution(scores: Sequence[int], threshold: float) -> dict[str, Any]:
    """min / median / max / mean plus how many samples fall under `threshold`."""
    if not scores:
        return {
            "n": 0,
            "min": None,
            "median": None,
            "max": None,
            "mean": None,
            "below_threshold": 0,
            "below_threshold_pct": None,
        }
    below = sum(1 for s in scores if s < threshold)
    return {
        "n": len(scores),
        "min": min(scores),
        "median": round(float(statistics.median(scores)), 2),
        "max": max(scores),
        "mean": round(sum(scores) / len(scores), 2),
        "below_threshold": below,
        "below_threshold_pct": round(100.0 * below / len(scores), 2),
    }


def missingness_baseline(
    records: Sequence[dict[str, Any]],
    labels: Sequence[int],
    prefix: str = MISSINGNESS_MARKER_PREFIX,
) -> dict[str, Any]:
    """Trivial classifier: predict AI iff the record carries a `prefix` key.

    It reads no value and models no behaviour, so whatever accuracy it reaches
    is the share of the separation that instrumentation alone explains.

    AUC is computed in closed form as (TPR + TNR) / 2. For a binary predictor
    every positive ties with every other positive, and a ROC built one point per
    sample without collapsing ties reports the wrong area for exactly this
    shape; the closed form has no such failure mode.
    """
    tp = fp = tn = fn = 0
    for record, label in zip(records, labels):
        predicted_ai = any(key.startswith(prefix) for key in record)
        if label == 1 and predicted_ai:
            tp += 1
        elif label == 1:
            fn += 1
        elif predicted_ai:
            fp += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    positives = tp + fn
    negatives = tn + fp
    tpr = tp / positives if positives else None
    fpr = fp / negatives if negatives else None
    tnr = tn / negatives if negatives else None
    auc = (tpr + tnr) / 2 if tpr is not None and tnr is not None else None
    precision = tp / (tp + fp) if (tp + fp) else None
    return {
        "marker_prefix": prefix,
        "n": total,
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "accuracy": round((tp + tn) / total, 4) if total else None,
        "precision": round(precision, 4) if precision is not None else None,
        "tpr": round(tpr, 4) if tpr is not None else None,
        "fpr": round(fpr, 4) if fpr is not None else None,
        "auc": round(auc, 4) if auc is not None else None,
    }


def _table_counts(conn: sqlite3.Connection, sql: str) -> dict[str, int]:
    """Run a two-column `GROUP BY` count, tolerating a missing table."""
    try:
        return {str(row[0]): int(row[1]) for row in conn.execute(sql)}
    except sqlite3.DatabaseError:
        return {}


def collect_input_counts(db_path: Path) -> dict[str, Any]:
    """Row counts per source feeding load_dataset, for artifact provenance."""
    counts: dict[str, Any] = {
        "db_path": str(db_path),
        "db_present": db_path.exists(),
        "ioc_session_files": len(list(DATA_DIR.glob("ioc_session_*.json"))),
        "ai_baseline_files": len(list(DATA_DIR.glob("ai_baseline_*.json"))),
        "session_jsonl_files": len(list(SESSIONS_DIR.glob("*.jsonl")))
        if SESSIONS_DIR.exists()
        else 0,
        "external_ai_profiles": {},
        "sessions_rows": {},
        "sessions_rows_passing_length_filter": {},
    }
    if not counts["db_present"]:
        return counts

    try:
        conn = open_readonly(db_path)
    except sqlite3.DatabaseError:
        return counts
    try:
        counts["external_ai_profiles"] = _table_counts(
            conn,
            "SELECT source, COUNT(*) FROM external_ai_profiles"
            " WHERE features_json IS NOT NULL AND features_json != '{}'"
            " GROUP BY source",
        )
        counts["sessions_rows"] = _table_counts(
            conn, "SELECT actor_type, COUNT(*) FROM sessions GROUP BY actor_type"
        )
        counts["sessions_rows_passing_length_filter"] = _table_counts(
            conn,
            "SELECT actor_type, COUNT(*) FROM sessions"
            " WHERE metrics IS NOT NULL"
            f" AND length(metrics) > {MIN_METRICS_BLOB_BYTES}"
            " GROUP BY actor_type",
        )
    finally:
        conn.close()
    return counts


def _build_commit() -> dict[str, str]:
    """Identity of the code that produced the artifact ('unknown' if unresolvable)."""
    try:
        with _scratch_db_env():
            from defensestack.build_info import BUILD_INFO
        return dict(BUILD_INFO)
    except Exception:
        return {"commit": "unknown", "branch": "unknown", "committed_at": "unknown"}


def _active_threshold() -> float:
    """Live threshold, read through the single source of truth. Never a literal."""
    with _scratch_db_env():
        from defensestack.calibration_source import get_active_threshold
    return get_active_threshold(DATA_DIR, use_cache=False)


def _group_indices(
    labels: Sequence[int], origins: Sequence[str] | None
) -> dict[str, list[int]]:
    """Sample indices per reported group: the two classes, then origin tags."""
    groups: dict[str, list[int]] = {
        "ai": [i for i, label in enumerate(labels) if label == 1],
        "human": [i for i, label in enumerate(labels) if label != 1],
    }
    if origins:
        for index, origin in enumerate(origins):
            groups.setdefault(f"origin:{origin}", []).append(index)
    return groups


def build_report(
    records: Sequence[dict[str, Any]],
    labels: Sequence[int],
    threshold: float,
    origins: Sequence[str] | None = None,
    inputs: dict[str, Any] | None = None,
    marker_prefix: str = MISSINGNESS_MARKER_PREFIX,
) -> dict[str, Any]:
    """Full ablation report: key spaces, both score distributions, the baseline."""
    ai_records = [r for r, label in zip(records, labels) if label == 1]
    human_records = [r for r, label in zip(records, labels) if label != 1]

    ai_keys = observable_keys(ai_records)
    human_keys = observable_keys(human_records)
    shared_keys = ai_keys & human_keys

    full_scores = score_records(records)
    restricted_scores = score_records(records, shared_keys)
    deltas = [full - restricted for full, restricted in zip(full_scores, restricted_scores)]

    groups = _group_indices(labels, origins)
    full_space: dict[str, Any] = {}
    restricted_space: dict[str, Any] = {}
    delta_by_group: dict[str, Any] = {}
    for name, indices in groups.items():
        full_space[name] = distribution([full_scores[i] for i in indices], threshold)
        restricted_space[name] = distribution(
            [restricted_scores[i] for i in indices], threshold
        )
        group_deltas = [deltas[i] for i in indices]
        delta_by_group[name] = {
            "median": round(float(statistics.median(group_deltas)), 2)
            if group_deltas
            else None,
            "max": max(group_deltas) if group_deltas else None,
        }

    return {
        "artifact": "pbq1_feature_ablation",
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "build": _build_commit(),
        "active_threshold": threshold,
        "threshold_source": "defensestack.calibration_source",
        "inputs": inputs or {},
        "dataset": {
            "n_total": len(records),
            "n_ai": len(ai_records),
            "n_human": len(human_records),
            "origins": {
                origin: origins.count(origin) for origin in sorted(set(origins))
            }
            if origins
            else None,
        },
        "feature_space": {
            "ai_observable_count": len(ai_keys),
            "human_observable_count": len(human_keys),
            "shared_count": len(shared_keys),
            "ai_only_count": len(ai_keys - human_keys),
            "human_only_count": len(human_keys - ai_keys),
            "shared": sorted(shared_keys),
            "ai_only": sorted(ai_keys - human_keys),
            "human_only": sorted(human_keys - ai_keys),
        },
        "full_space": full_space,
        "restricted_space": restricted_space,
        "score_delta": delta_by_group,
        "missingness_baseline": missingness_baseline(records, labels, marker_prefix),
    }


def _fmt(value: Any) -> str:
    return "-" if value is None else str(value)


def format_summary(report: dict[str, Any]) -> str:
    """Readable rendering of the report, printed by the CLI."""
    lines: list[str] = []
    dataset = report["dataset"]
    space = report["feature_space"]
    lines.append("PBQ1 restricted-feature ablation")
    lines.append(
        f"  build {report['build'].get('commit')}"
        f"  threshold {report['active_threshold']}"
        f"  samples {dataset['n_total']} ({dataset['n_ai']} AI / {dataset['n_human']} human)"
    )
    if dataset.get("origins"):
        origins = ", ".join(f"{k}={v}" for k, v in dataset["origins"].items())
        lines.append(f"  origins: {origins}")
    lines.append(
        f"  observable keys: AI {space['ai_observable_count']},"
        f" human {space['human_observable_count']},"
        f" shared {space['shared_count']},"
        f" AI-only {space['ai_only_count']},"
        f" human-only {space['human_only_count']}"
    )

    header = f"  {'group':<24}{'n':>6}{'min':>6}{'median':>8}{'max':>6}{'<thr':>6}"
    for title, key in (("Full space", "full_space"), ("Restricted space", "restricted_space")):
        lines.append("")
        lines.append(f"  {title}")
        lines.append(header)
        for group, stats in report[key].items():
            lines.append(
                f"  {group:<24}{stats['n']:>6}{_fmt(stats['min']):>6}"
                f"{_fmt(stats['median']):>8}{_fmt(stats['max']):>6}"
                f"{stats['below_threshold']:>6}"
            )

    baseline = report["missingness_baseline"]
    lines.append("")
    lines.append(
        f"  Missingness-only baseline ('{baseline['marker_prefix']}*' key present"
        f" => AI): accuracy {_fmt(baseline['accuracy'])}, AUC {_fmt(baseline['auc'])},"
        f" TPR {_fmt(baseline['tpr'])}, FPR {_fmt(baseline['fpr'])}"
    )
    return "\n".join(lines)


def artifact_path(report: dict[str, Any], out: Path | None) -> Path:
    """Dated, SHA-stamped filename so runs accumulate instead of overwriting."""
    if out is not None:
        return out
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    commit = report["build"].get("commit", "unknown")
    return DATA_DIR / f"feature_ablation_{stamp}_{commit}.json"


def run(
    db_path: Path, marker_prefix: str = MISSINGNESS_MARKER_PREFIX
) -> dict[str, Any]:
    """Load the calibration dataset read-only and return the ablation report."""
    load_dataset = dataset_loader()
    with readonly_dataset_db(db_path):
        data = load_dataset(SESSIONS_DIR)
    records, labels = data[0], data[1]
    # The loader returns an (X, y) pair that may also carry per-sample origin
    # tags. A loader without them (older caller, test fixture) must still work,
    # so the tags are used only when they line up with the labels.
    origins = getattr(data, "origins", None)
    if not (isinstance(origins, list) and len(origins) == len(labels)):
        origins = None
    return build_report(
        records,
        labels,
        threshold=_active_threshold(),
        origins=origins,
        inputs=collect_input_counts(db_path),
        marker_prefix=marker_prefix,
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PBQ1 restricted-feature ablation (read-only)."
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=_DEFAULT_DB,
        help="Database to measure, opened read-only (default: the configured one).",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="Artifact path (default: data/feature_ablation_<utc>_<sha>.json).",
    )
    parser.add_argument(
        "--no-artifact",
        action="store_true",
        help="Print the summary without writing any file.",
    )
    parser.add_argument(
        "--marker-prefix",
        default=MISSINGNESS_MARKER_PREFIX,
        help="Key prefix used by the missingness-only baseline.",
    )
    args = parser.parse_args(argv)

    report = run(args.db, marker_prefix=args.marker_prefix)
    print(format_summary(report))

    if args.no_artifact:
        return 0
    path = artifact_path(report, args.out)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"\nArtifact written to {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
