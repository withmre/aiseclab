#!/usr/bin/env python3
"""B.12: Train the RandomForest AI vs Human classifier and save model.

Loads all sessions from logs/sessions/, splits by label (model.startswith("human:")),
trains the classifier, prints performance, and saves to data/ml_model.joblib.

Usage:
    python scripts/train_ml.py [--sessions-dir logs/sessions] [--out data/ml_model.joblib]
    python scripts/train_ml.py --dry-run   # print session stats without training
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

# Ensure project root is on path when run as a script
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.ingester import _load_session_file, LOGS_DIR  # type: ignore[attr-defined]
from analyzer.ml_classifier import train_classifier, save_model


def _load_sessions(sessions_dir: Path) -> tuple[list[dict], list[dict]]:
    human, ai = [], []
    for path in sorted(sessions_dir.glob("*.jsonl")):
        result = _load_session_file(path)
        if result is None:
            continue
        metrics = result.get("metrics", {})
        if not metrics:
            continue
        label = str(result.get("ground_truth_label") or "").lower()
        if label == "human" or result.get("is_human"):
            human.append(metrics)
        elif label == "ai":
            ai.append(metrics)
    return human, ai


def main() -> None:
    parser = argparse.ArgumentParser(description="Train AISecLab ML classifier (B.12)")
    parser.add_argument("--sessions-dir", default=str(LOGS_DIR))
    parser.add_argument("--out", default="data/ml_model.joblib")
    parser.add_argument("--dry-run", action="store_true", help="Print stats only, no training")
    args = parser.parse_args()

    sessions_dir = Path(args.sessions_dir)
    if not sessions_dir.exists():
        print(f"[ERROR] Sessions dir not found: {sessions_dir}", file=sys.stderr)
        sys.exit(1)

    print(f"Loading sessions from {sessions_dir} …")
    human_sessions, ai_sessions = _load_sessions(sessions_dir)
    print(f"  Human sessions : {len(human_sessions)}")
    print(f"  AI sessions    : {len(ai_sessions)}")

    if args.dry_run:
        print("[dry-run] Stopping before training.")
        return

    min_per_class = 3
    if len(human_sessions) < min_per_class or len(ai_sessions) < min_per_class:
        print(
            f"[ERROR] Need at least {min_per_class} sessions per class to train. "
            f"Run human_session_logger.py (B.8) and AI baseline runs (B.9) first.",
            file=sys.stderr,
        )
        sys.exit(1)

    print("Training RandomForest classifier …")
    artifacts = train_classifier(human_sessions, ai_sessions)
    perf = artifacts["performance"]
    print(f"  Accuracy  : {perf['accuracy']:.3f}")
    print(f"  Precision : {perf['precision']:.3f}")
    print(f"  Recall    : {perf['recall']:.3f}")
    print(f"  F1        : {perf['f1']:.3f}")
    print(f"  Supervised: {'yes' if perf.get('is_supervised') else 'no'}")

    importances = perf.get("feature_importances", {})
    if importances:
        top = sorted(importances.items(), key=lambda x: x[1], reverse=True)[:5]
        print("  Top-5 features:")
        for feat, imp in top:
            print(f"    {feat:<35} {imp:.4f}")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    save_model(artifacts, str(out_path))
    print(f"Model saved → {out_path}")


if __name__ == "__main__":
    main()
