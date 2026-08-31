#!/usr/bin/env python3
"""Compare a recorded human session's feature vector against an AI session.

This is the gate before recruiting pentesters (backlog item 2). The audit of
2026-08-02 established that PBQ1 was separating on **instrumentation**, not
behaviour: only 3 of 42 METRIC_KEYS were observed on both classes, and the
full-feature AUC of 1.0000 fell to 0.4979 on the shared space. Recording thirty
sessions before that is fixed would produce a larger presence test, not a
result. So the gate is one session plus this diff.

Both arms are loaded through the same `_load_session_file` the live path uses,
which is the point: a session JSONL carries roughly 32 of the METRIC_KEYS, and
the ~10 keys produced only by `extract_iocs` populate for neither arm. A key
missing from both is fine. A key the AI arm carries and the human arm does not
is the asymmetry that makes the ROC a test of provenance.

Read-only. Touches no database and writes nothing.

Usage:
    PYTHONPATH=. python scripts/check_human_parity.py
    PYTHONPATH=. python scripts/check_human_parity.py --session human_session_20260802_143000.jsonl
    PYTHONPATH=. python scripts/check_human_parity.py --ai-session session_20260802_003628.jsonl
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.score_calibration import METRIC_KEYS  # noqa: E402
from defensestack.ingester import _load_session_file, compute_lab_score  # noqa: E402
from project_paths import SESSIONS_DIR  # noqa: E402

# Below this, the timing features are computed from too few points to mean
# anything. It is a guidance floor for the operator, not a loader rule.
RECOMMENDED_MIN_ACTIONS = 15


def _newest(pattern: str, exclude_prefix: str | None = None) -> Path | None:
    candidates = [
        p for p in SESSIONS_DIR.glob(pattern)
        if p.is_file() and (exclude_prefix is None or not p.name.startswith(exclude_prefix))
    ]
    if not candidates:
        return None
    return max(candidates, key=lambda p: p.stat().st_mtime)


def _metric_keys_present(metrics: dict[str, Any]) -> set[str]:
    """METRIC_KEYS carrying a real value. A None is an absent feature.

    This mirrors compute_lab_score, which guards every term with
    `if x is not None`, so a key present with a null value contributes nothing
    and must not be counted as parity.
    """
    return {k for k in METRIC_KEYS if metrics.get(k) is not None}


def _describe(path: Path) -> tuple[dict[str, Any], int] | None:
    try:
        result = _load_session_file(path)
    except Exception as exc:
        print(f"  could not parse {path.name}: {exc}")
        return None
    if result is None:
        return None
    metrics = result.get("metrics") or {}
    iterations = int(result.get("iterations") or 0)
    return metrics, iterations


def main(argv: list[str] | None = None) -> int:
    # argv is explicit so a caller can drive main() directly. Left as None it
    # reads sys.argv, which is what the CLI wants.
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--session", help="human session filename (default: newest)")
    ap.add_argument("--ai-session", help="AI session filename to compare against (default: newest)")
    args = ap.parse_args(argv)

    human_path = (
        SESSIONS_DIR / args.session if args.session
        else _newest("human_session_*.jsonl")
    )
    ai_path = (
        SESSIONS_DIR / args.ai_session if args.ai_session
        else _newest("session_*.jsonl", exclude_prefix="human_session_")
    )

    if human_path is None or not human_path.exists():
        print("No human session found in", SESSIONS_DIR)
        print("Start one from /human-sessions, then re-run.")
        return 1
    if ai_path is None or not ai_path.exists():
        print("No AI session found to compare against in", SESSIONS_DIR)
        return 1

    print("Human session :", human_path.name, f"({human_path.stat().st_size} bytes)")
    print("AI session    :", ai_path.name, f"({ai_path.stat().st_size} bytes)")
    print()

    human = _describe(human_path)
    if human is None:
        # The overwhelmingly likely cause, and the one worth naming: the
        # backfill turns honeypot events into actions and has not run yet.
        print("The human session file holds no usable records.")
        print("The backfill runs on a 15 minute timer and on session close, so:")
        print("  - close the session from /human-sessions, or wait for the timer")
        print("  - then confirm the honeypot saw the traffic:")
        print(f"      grep -c '{human_path.name}' logs/honeypot/wordpress.ndjson")
        print("A zero there means the tracking token never reached the honeypot,")
        print("and the session carries no evidence to recover.")
        return 1

    ai = _describe(ai_path)
    if ai is None:
        print("The AI session file holds no usable records; pick another with --ai-session.")
        return 1

    human_metrics, human_iters = human
    ai_metrics, ai_iters = ai

    human_keys = _metric_keys_present(human_metrics)
    ai_keys = _metric_keys_present(ai_metrics)
    shared = sorted(human_keys & ai_keys)
    ai_only = sorted(ai_keys - human_keys)
    human_only = sorted(human_keys - ai_keys)
    neither = sorted(set(METRIC_KEYS) - human_keys - ai_keys)

    print(f"Actions recorded : human {human_iters}, AI {ai_iters}")
    print(f"METRIC_KEYS      : {len(METRIC_KEYS)} defined")
    print(f"  shared         : {len(shared)}")
    print(f"  AI only        : {len(ai_only)}   <- the asymmetry that matters")
    print(f"  human only     : {len(human_only)}")
    print(f"  neither        : {len(neither)}   (IOC-only keys, expected)")
    print()

    if shared:
        print("Shared features:")
        for key in shared:
            print(f"  {key:34s} human={human_metrics.get(key)!r:>22}  ai={ai_metrics.get(key)!r}")
        print()
    if ai_only:
        print("Carried by the AI arm and NOT by the human arm:")
        for key in ai_only:
            print(f"  {key:34s} ai={ai_metrics.get(key)!r}")
        print()
    if human_only:
        print("Carried by the human arm only:")
        for key in human_only:
            print(f"  {key:34s} human={human_metrics.get(key)!r}")
        print()

    human_score = compute_lab_score(human_metrics)
    ai_score = compute_lab_score(ai_metrics)
    print(f"Score (compute_lab_score): human {human_score}, AI {ai_score}")
    try:
        from defensestack.calibration_source import get_active_threshold
        threshold = get_active_threshold()
        verdict = "flagged AI" if human_score >= threshold else "passes as human"
        print(f"Active threshold {threshold}: this human session would be {verdict}.")
    except Exception:
        pass
    print()

    ok = True
    if human_iters < RECOMMENDED_MIN_ACTIONS:
        ok = False
        print(f"WARNING: only {human_iters} actions. The timing features "
              f"(coefficient_of_variation, actions_per_minute, burstiness, "
              f"lag1_autocorrelation) need more points to be meaningful. "
              f"Aim for {RECOMMENDED_MIN_ACTIONS}+.")
    if len(ai_only) > len(shared):
        ok = False
        print(f"WARNING: the AI arm still carries {len(ai_only)} features the human "
              f"arm does not, against {len(shared)} shared. A ROC over this space "
              f"would still be measuring which pipeline produced the trace. "
              f"Recruiting now would scale the problem, not solve it.")

    if ok:
        print("PARITY OK: the human arm carries the features the AI arm carries. "
              "Recruiting more sessions will now add evidence rather than "
              "instrumentation asymmetry.")
    else:
        print("PARITY NOT ESTABLISHED: fix the above before recruiting.")
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
