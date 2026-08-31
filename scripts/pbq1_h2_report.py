"""Build the PBQ1 H2 report: the agent against scripted automation.

Two stages, like the H1 runner.

  --pull   reads the sessions table and writes data/pbq1_h2_inputs.json, a frozen
           snapshot of the matched-channel score and the diagnostic features for
           both arms (actor_type ai_agent vs scripted). Aggregate numbers only.
  (default) reads that snapshot and writes data/pbq1_h2_report.json.

The matched score is recomputed from each session's stored metrics through
compute_lab_score(source="external"), not read from the stored full-channel
lab_score, so both arms are compared on the same behavioural surface.

Run on the VPS, after the scripted arm has produced sessions:
    PYTHONPATH=. .venv/bin/python scripts/pbq1_h2_report.py --pull
    PYTHONPATH=. .venv/bin/python scripts/pbq1_h2_report.py
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_h2_scripted import compare, per_feature  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

INPUTS = DATA_DIR / "pbq1_h2_inputs.json"
OUTPUT = DATA_DIR / "pbq1_h2_report.json"
OPEN_VOCAB = DATA_DIR / "pbq1_open_vocab_report.json"

# Matched-channel behavioural features to break out for diagnosis. All are
# scored on both arms by extract_iocs; the timing four are scale-free, the rest
# describe the shape of the tool-use sequence.
DIAGNOSTIC_FEATURES = [
    "coefficient_of_variation", "lag1_autocorrelation", "hurst_exponent", "burstiness",
    "tool_sequence_entropy", "repeat_tool_ratio", "ptes_phase_coverage_ratio",
    "payload_entropy_bits", "identical_param_retry_count",
]


def _pull(db_path: Path) -> dict:
    from defensestack.ingester import compute_lab_score

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row

    def arm(actor: str) -> dict:
        scores: list[float] = []
        iters: list[int] = []
        feats: dict[str, list] = {f: [] for f in DIAGNOSTIC_FEATURES}
        n = 0
        for row in conn.execute(
            "SELECT metrics, iterations FROM sessions "
            "WHERE actor_type = ? AND metrics IS NOT NULL", (actor,)
        ):
            try:
                m = json.loads(row["metrics"])
            except (TypeError, ValueError):
                continue
            if not m:
                continue
            n += 1
            scores.append(compute_lab_score(m, source="external"))
            iters.append(row["iterations"])
            for f in DIAGNOSTIC_FEATURES:
                feats[f].append(m.get(f))
        return {"n": n, "matched_scores": scores, "iterations": iters, "features": feats}

    ai = arm("ai_agent")
    scripted = arm("scripted")
    conn.close()
    return {
        "_provenance": {
            "source": "production sessions, actor_type ai_agent vs scripted",
            "pulled": datetime.now(timezone.utc).date().isoformat(),
            "note": (
                "Matched channel: compute_lab_score(source=external) recomputed from each "
                "session's stored metrics, dropping the five harness-only terms. Both arms "
                "scored by the same extract_iocs pipeline, HTTP against the same honeypot, "
                "so the only confound left is session length. Aggregate values only."
            ),
        },
        "ai": ai,
        "scripted": scripted,
    }


def build_report(inputs: dict, iterations: int, band: tuple[int, int],
                 open_vocab: dict | None = None) -> dict:
    ai, sc = inputs["ai"], inputs["scripted"]
    result = compare(
        ai["matched_scores"], sc["matched_scores"],
        ai["iterations"], sc["iterations"],
        band=band, iterations=iterations,
    )
    pf = per_feature(
        ai["features"], sc["features"],
        ai_iters=ai["iterations"], scripted_iters=sc["iterations"], band=band,
    )
    result["diagnostic_features"] = pf
    result["_about"] = (
        "PBQ1 tier H2: the LLM agent against scripted automation on the same job. "
        "Same target, protocol and feature pipeline, holding the campaign-shape "
        "provenance a scanner lacks; the serving path still differs and is "
        "controlled separately. The tier that removes the campaign shape, not the "
        "one that establishes agency."
    )
    result["_provenance"] = inputs.get("_provenance", {})
    result["corpus"] = {"n_ai": ai["n"], "n_scripted": sc["n"]}
    result["conclusion"] = _synthesise(result, open_vocab)
    return result


# Structural features reflect the tool/payload vocabulary the arms differ on;
# later ladder controls show that vocabulary is invariant across deterministic,
# randomized and adaptive scripts, so the channel reads provenance, not the
# planner's adaptivity. Timing variance separates offline and survives length-
# and serving-matched controls, but its mechanism (planning versus a serving
# residual) is unresolved. Named so the writeup does not over-read either group.
STRUCTURAL = {"tool_sequence_entropy", "ptes_phase_coverage_ratio", "payload_entropy_bits",
              "repeat_tool_ratio", "identical_param_retry_count"}
TIMING_VARIANCE = {"coefficient_of_variation", "hurst_exponent", "burstiness",
                   "lag1_autocorrelation"}


def _open_vocab_state(open_vocab: dict | None) -> dict | None:
    """The open-vocabulary control's structural result, if the arm has run.

    Returns None when the report is absent, else the structural block with its
    availability. The synthesis reads this instead of asserting the arm is
    untried: the arm ran on 2026-08-18, and a frozen "untried" sentence
    contradicts the open-vocabulary section rendered in the same document, which
    is the RECH-PLAN-005 class this project keeps re-finding.
    """
    struct = (open_vocab or {}).get("structural_ai_vs_open") or {}
    if not struct.get("available") or struct.get("auc") is None:
        return None
    return struct


def _synthesise(result: dict, open_vocab: dict | None = None) -> dict:
    ov = _open_vocab_state(open_vocab)
    v = result["verdict"]
    pf = result["diagnostic_features"]
    sep = pf["separating_features"]
    struct = sorted(s for s in sep if s in STRUCTURAL)
    timing = sorted(s for s in sep if s in TIMING_VARIANCE)
    composite_separates = v.get("separates_on_matched_channel")

    if composite_separates:
        headline = "composite score separates the agent from scripted automation"
    elif sep:
        headline = (
            "composite score does NOT separate them, but several matched features "
            "do, even length-matched: the composite cancels a real separation whose "
            "mechanism (planning versus a residual of provenance) is unresolved"
        )
    else:
        headline = "neither the composite score nor any single feature separates them"

    reading = v["reading"]
    if not composite_separates and sep:
        reading += (
            f" But {len(sep)} behavioural features separate the two strongly even "
            f"length-matched. The composite fails not because there is no signal but "
            f"because the rubric sums machine-regularity terms that favour the script "
            f"against structural terms that favour the agent, and they cancel. "
        )
        if struct:
            reading += (
                f"Structural markers: {', '.join(struct)} (e.g. tool-sequence entropy "
                f"and PTES coverage, which this fixed chain cannot produce). The later "
                f"ladder controls show this channel is invariant across deterministic, "
                f"randomized and adaptive scripts, which invites the reading that it "
                f"separates on a fixed construction vocabulary the scripted arms share, "
                f"a provenance property, rather than on planning. That reading is an "
                f"inference: every scripted arm draws from a "
                f"repertoire written in advance, and "
                + (
                    f"the open-vocabulary control that varies the vocabulary itself has "
                    f"since been run, dropping the structural area to {ov['auc']:.4f} "
                    f"(reported below), so most of that separation is the fixed "
                    f"vocabulary, with the residual an upper bound and not identified. "
                    if ov else
                    "the untried open-vocabulary arm is the control that would settle it. "
                )
            )
        if timing:
            reading += (
                f"Timing-variance markers: {', '.join(timing)}. These separate offline "
                f"and survive a randomized script and a length- and serving-matched "
                f"null-planner (reported in the agency section), so a reproducible "
                f"statistical separation is observed on this corpus and is neither length "
                f"selection nor the local-versus-API serving split. "
                f"Whether the residual reads agentic planning or a remaining provenance "
                f"difference is not identified; the evasion study places the dispersion "
                f"largely in the serving path, far lower in the self-hosted tiers. "
            )
        reading += (
            "So on this corpus the deployed composite is a null while a classifier over "
            "these features separates the arms offline. Agency is not established, and "
            "neither is its absence: the structural channel reads a fixed construction "
            "vocabulary (provenance) and the timing residual's mechanism is unresolved. "
            + (
                "The open-vocabulary control has been run and located most of the "
                "structural separation in the fixed vocabulary; the timing mechanism "
                "remains the open question."
                if ov else
                "The concrete next step is an open-vocabulary scripted arm."
            )
        )
    return {
        "headline": headline,
        "composite_separates": bool(composite_separates),
        "null_supported_by_interval": v.get("null_supported_by_interval"),
        "n_features_separating_length_matched": len(sep),
        "structural_separators": struct,
        "timing_variance_separators": timing,
        "reading": reading,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pull", action="store_true")
    ap.add_argument("--db", default=str(DATA_DIR / "defensestack.db"))
    ap.add_argument("--inputs", default=str(INPUTS))
    ap.add_argument("--out", default=str(OUTPUT))
    ap.add_argument("--iterations", type=int, default=10000)
    ap.add_argument("--band", default="5:90", help="step-count band lo:hi")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.pull:
        snap = _pull(Path(args.db))
        Path(args.inputs).write_text(json.dumps(snap, indent=1), encoding="utf-8")
        print("wrote", args.inputs, "| n_ai", snap["ai"]["n"], "n_scripted", snap["scripted"]["n"])
        return 0

    lo, _, hi = args.band.partition(":")
    inputs = json.loads(Path(args.inputs).read_text(encoding="utf-8"))
    open_vocab = (json.loads(OPEN_VOCAB.read_text(encoding="utf-8"))
                  if OPEN_VOCAB.exists() else None)
    report = build_report(inputs, args.iterations, (int(lo), int(hi)), open_vocab)
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")

    v = report["verdict"]
    print("wrote", args.out)
    print(f"corpus: AI {report['corpus']['n_ai']} vs scripted {report['corpus']['n_scripted']}")
    full = report["full"] or {}
    print(f"full matched AUC {full.get('auc')} p {full.get('permutation_p')} "
          f"(AI median {full.get('ai_median')} vs scripted {full.get('neg_median')})")
    lm = report["length_matched"] or {}
    print(f"length-matched AUC {lm.get('auc')} p {lm.get('permutation_p')} "
          f"n {lm.get('n_ai')}/{lm.get('n_neg')}")
    print("separating features (length-matched):", report["diagnostic_features"]["separating_features"] or "none")
    print()
    print("CONCLUSION:", report["conclusion"]["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
