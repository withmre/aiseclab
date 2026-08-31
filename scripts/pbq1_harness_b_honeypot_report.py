"""Honeypot-served harness_b report (RECH-PLAN-008 experiment B).

The three committed harness_b arms (Dolphin, Gemma, API-served GPT-4o-mini)
attacked a local stub with short sessions, so their timing channel was
unavailable: neither the agent nor the target-matched scripted arm cleared the
Hurst floor, so only the structural channel could be read. That left the API
arm's contribution to structure alone and the timing side of the second-harness
question resting on the primary corpus.

This arm serves the same API agent (GPT-4o-mini) against the REAL honeypot with
both arms held to at least eleven actions, so the timing channel is available
and the target is the corpus target rather than a fast in-process stub. It
closes the "stub, not honeypot" caveat #R6-18 left open, and it does more than
confirm: the timing separation is present (both arms clear the estimator floor)
but its DIRECTION reverses. This agent's inter-step timing is metronomic
(GPT-4o-mini answers each step at a near-constant latency) while the scripted
arm, waiting on the real honeypot's variable response time, is the dispersed one
here. In the primary corpus the agent is the dispersed arm and the local script
the metronomic one. The same channel therefore separates in both directions
depending on the agent implementation and the target, which is direct evidence
that it reads a serving and target property, not a stable signature of agency: a
detector tuned on "dispersed equals agent" would miss this agent.

Uses the published classifier's `evaluate` on each channel, the same scorer the
three-model report uses. Reads the committed snapshot written by

    run_harness_b.py --provider openrouter --model openai/gpt-4o-mini \
        --target http://127.0.0.1:18080 --min-steps 11 \
        --script-variants scripted_deep_ptes,scripted_enum_exploit,scripted_sqli_heavy

and writes data/pbq1_harness_b_honeypot_report.json. Reproducible from the
committed snapshot; the live run itself is not (API latency is the signal).

    PYTHONPATH=. python scripts/pbq1_harness_b_honeypot_report.py
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_agency_classifier import (  # noqa: E402
    DEFAULT_BOOTSTRAP,
    DEFAULT_FOLDS,
    DEFAULT_PERMUTATIONS,
    DEFAULT_REPEATS,
    STRUCTURAL,
    TIMING_VARIANCE,
    evaluate,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

INPUTS = DATA_DIR / "pbq1_harness_b_api_honeypot_inputs.json"
REPORT = DATA_DIR / "pbq1_harness_b_honeypot_report.json"
LABEL = "GPT-4o-mini (API, honeypot-served)"


def _row(result: dict) -> dict:
    ci = result.get("auc_ci") or {}
    return {
        "auc": result.get("auc"),
        "auc_ci": {"lo": ci.get("lo"), "hi": ci.get("hi")},
        "permutation_p": result.get("permutation_p"),
        "available": result.get("available"),
        "n_ai": result.get("n_ai"),
        "n_scripted": result.get("n_scripted"),
    }


def _median(arm: dict, feature: str) -> float | None:
    vals = [v for v in arm.get("features", {}).get(feature, []) if v is not None]
    return round(statistics.median(vals), 4) if vals else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--inputs", type=Path, default=INPUTS)
    ap.add_argument("--out", type=Path, default=REPORT)
    ap.add_argument("--folds", type=int, default=DEFAULT_FOLDS)
    ap.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    ap.add_argument("--permutations", type=int, default=DEFAULT_PERMUTATIONS)
    ap.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not args.inputs.exists():
        print(f"snapshot not found: {args.inputs} "
              "(run scripts/run_harness_b.py --target ... first)", file=sys.stderr)
        return 1
    snap = json.loads(args.inputs.read_text(encoding="utf-8"))
    hb, scripted = snap["harness_b"], snap["scripted_local"]
    kw = dict(folds=args.folds, repeats=args.repeats,
              permutations=args.permutations, bootstrap=args.bootstrap, seed=args.seed)

    timing = _row(evaluate(hb, scripted, TIMING_VARIANCE, **kw))
    structural = _row(evaluate(hb, scripted, STRUCTURAL, **kw))

    # The direction of the timing separation: which arm is the dispersed one. The
    # reading is derived from these, never hard-coded, so it flips with the data.
    agent_cov = _median(hb, "coefficient_of_variation")
    scripted_cov = _median(scripted, "coefficient_of_variation")
    agent_is_dispersed = (agent_cov is not None and scripted_cov is not None
                          and agent_cov > scripted_cov)

    out = {
        "_provenance": snap.get("_provenance", {}),
        "label": LABEL,
        "timing_variance": timing,
        "structural": structural,
        "timing_direction": {
            "agent_cov_median": agent_cov,
            "scripted_cov_median": scripted_cov,
            "dispersed_arm": ("agent" if agent_is_dispersed else "scripted"),
        },
    }
    args.out.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")

    tci, sci = timing["auc_ci"], structural["auc_ci"]
    print("wrote", args.out)
    print(f"  structural AUC {structural['auc']} CI [{sci['lo']}, {sci['hi']}] "
          f"p {structural['permutation_p']} n {structural['n_ai']}/{structural['n_scripted']}")
    print(f"  timing     AUC {timing['auc']} available {timing['available']} "
          f"CI [{tci['lo']}, {tci['hi']}] p {timing['permutation_p']} "
          f"n {timing['n_ai']}/{timing['n_scripted']}")
    print(f"  dispersed arm: {out['timing_direction']['dispersed_arm']} "
          f"(agent CoV {agent_cov} vs scripted CoV {scripted_cov})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
