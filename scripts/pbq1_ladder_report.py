"""PBQ1 adversarial ladder, rung S1: is the timing separation agency or rigidity?

The external review asked whether the timing-variance AUC (AI against the
deterministic S0 script) reads agency or merely the S0 script's rigidity. This
compares the SAME AI arm against a randomized S1 script (shuffled order and
payloads, random retries, exponential inter-step pauses) on the SAME three
timing features, reusing the frozen agency classifier unchanged.

Anti-drift: the AI and S0 arms come from the committed `data/pbq1_h2_inputs.json`,
so the AI-vs-S0 row reproduces the published timing AUC exactly. Only the S1 arm
is newly pulled. Nothing here rewrites `pbq1_h2_inputs.json` or any published
figure; S1 lives under its own `actor_type='scripted_s1'`.

    # on the VPS, after: run_scripted_arm.py --mode s1 ... (writes scripted_s1 rows)
    PYTHONPATH=. .venv/bin/python scripts/pbq1_ladder_report.py --pull
    # anywhere, from the committed ladder snapshot:
    PYTHONPATH=. python scripts/pbq1_ladder_report.py
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_agency_classifier import (  # noqa: E402
    ALL_SIX,
    DEFAULT_BOOTSTRAP,
    DEFAULT_FOLDS,
    DEFAULT_PERMUTATIONS,
    DEFAULT_REPEATS,
    compare,
)
from analyzer.permutation import DEFAULT_SEED  # noqa: E402
from project_paths import DATA_DIR  # noqa: E402

FROZEN = DATA_DIR / "pbq1_h2_inputs.json"            # committed ai + S0 arms
LADDER_INPUTS = DATA_DIR / "pbq1_h2_ladder_inputs.json"
LADDER_REPORT = DATA_DIR / "pbq1_h2_ladder_report.json"

# The six features the classifier reads. The pulled S1 arm carries exactly these,
# so its shape matches the frozen arm the classifier already knows.
PULL_FEATURES = list(ALL_SIX)


def _pull_arm(conn: sqlite3.Connection, actor: str) -> dict:
    """One arm, in the frozen-snapshot shape: aggregate feature values by name.

    Mirrors the arm extraction in scripts/pbq1_h2_report.py so the S1 arm is
    scored through the same matched channel as the AI and S0 arms."""
    from defensestack.ingester import compute_lab_score

    scores: list[float] = []
    iters: list[int] = []
    feats: dict[str, list] = {f: [] for f in PULL_FEATURES}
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
        for f in PULL_FEATURES:
            feats[f].append(m.get(f))
    return {"n": n, "matched_scores": scores, "iterations": iters, "features": feats}


def pull(db_path: Path) -> dict:
    frozen = json.loads(FROZEN.read_text(encoding="utf-8"))
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        s1 = _pull_arm(conn, "scripted_s1")
        s2 = _pull_arm(conn, "scripted_s2")
    finally:
        conn.close()
    snapshot = {
        "_provenance": {
            "source": "ai and scripted_s0 from committed pbq1_h2_inputs.json; "
                      "scripted_s1 and scripted_s2 pulled from production sessions",
            "pulled": datetime.now(timezone.utc).date().isoformat(),
            "note": "Same AI arm as the frozen H2 snapshot, so the AI-vs-S0 row "
                    "reproduces the published timing AUC. S1 and S2 are new; each "
                    "lives under its own isolated actor_type.",
        },
        "ai": frozen["ai"],
        "scripted_s0": frozen["scripted"],
        "scripted_s1": s1,
    }
    # S2 only appears once the adaptive study has run; omit an empty arm so the
    # report keeps its two-rung shape until then.
    if s2.get("n"):
        snapshot["scripted_s2"] = s2
    return snapshot


def _row_from(result: dict) -> dict:
    """Keep the fields the ladder report and its macros read from one feature set."""
    return {
        "auc": result.get("auc"),
        "auc_ci": result.get("auc_ci"),
        "permutation_p": result.get("permutation_p"),
        "n_ai": result.get("n_ai"),
        "n_scripted": result.get("n_scripted"),
        "available": result.get("available"),
        "reason": result.get("reason"),
    }


def _channels(ai: dict, scripted: dict, **kw) -> dict:
    """Run the frozen classifier once for one arm pair; keep both channels.

    A single compare() call evaluates every feature set, so the timing and
    structural rows come from the same fit rather than two runs of the classifier.
    """
    results = compare({"ai": ai, "scripted": scripted}, **kw)["results"]
    return {
        "timing_variance": _row_from(results.get("timing_variance", {})),
        "structural": _row_from(results.get("structural", {})),
    }


def _timing(ai: dict, scripted: dict, **kw) -> dict:
    """The timing-variance row for one arm pair (single-channel view)."""
    return _channels(ai, scripted, **kw)["timing_variance"]


def _verdict(s0: dict, s1: dict) -> dict:
    a0, a1 = s0.get("auc"), s1.get("auc")
    ci0, ci1 = s0.get("auc_ci") or {}, s1.get("auc_ci") or {}
    lo0, hi0 = ci0.get("lo"), ci0.get("hi")
    lo1, hi1 = ci1.get("lo"), ci1.get("hi")
    p1 = s1.get("permutation_p")
    if not s1.get("available") or a1 is None:
        return {"agency_survives": None, "state": "unavailable",
                "reading": f"S1 timing set unavailable ({s1.get('reason')}); the rung "
                           f"cannot be read at this n."}
    erosion = round(a0 - a1, 4) if (a0 is not None and a1 is not None) else None
    s1_above_chance = lo1 is not None and lo1 > 0.5
    # The two intervals overlap when S1's upper end reaches S0's lower end: then
    # the drop is not resolved even if the point estimates differ.
    cis_overlap = hi1 is not None and lo0 is not None and hi1 >= lo0
    if lo1 is not None and lo1 > 0.6:
        state, survives = "survives", True
        reading = (f"The timing separation SURVIVES randomization: AI vs S1 AUC {a1} "
                   f"CI [{lo1}, {hi1}], against AI vs S0 {a0} CI [{lo0}, {hi0}]. A non-LLM "
                   f"script that randomizes its own timing keeps the separation well above "
                   f"chance, so it is not the S0 script's rigidity; whether it reads agency "
                   f"or a residual of provenance is not settled by this control.")
    elif not s1_above_chance:
        state, survives = "collapses", False
        reading = (f"The timing separation COLLAPSES under randomization: AI vs S1 AUC "
                   f"{a1} CI [{lo1}, {hi1}] no longer excludes chance, against AI vs S0 "
                   f"{a0}. A randomized non-LLM script closes the gap, so the S0 figure "
                   f"read the script's rigidity, not agency.")
    else:
        state, survives = "eroded_underpowered", None
        reading = (f"The timing separation ERODES but does not collapse: AI vs S1 AUC {a1} "
                   f"CI [{lo1}, {hi1}] against AI vs S0 {a0} CI [{lo0}, {hi0}], a drop of "
                   f"{erosion}. The S1 interval still excludes chance (lower bound {lo1} "
                   f"above 0.5, permutation p {p1}), so the separation is not purely the "
                   f"S0 script's rigidity; but the two intervals overlap, so the drop is "
                   f"not established, and at n_scripted {s1.get('n_scripted')} the rung is "
                   f"underpowered. Reading: part of the S0 figure is a rigidity a "
                   f"randomized script removes, a residual timing signal survives, and a "
                   f"larger S1 arm is needed to tell agency from that remainder.")
    return {"ai_vs_s0_auc": a0, "ai_vs_s1_auc": a1, "erosion": erosion,
            "s1_excludes_chance": s1_above_chance, "cis_overlap": cis_overlap,
            "agency_survives": survives, "state": state, "reading": reading}


def _structural_reading(st0: dict, st1: dict, t0: dict, t1: dict) -> dict:
    """The structural channel under the same S0->S1 control, read honestly.

    The structural set separates the arms more strongly than timing, but S1 is a
    weak control for it: shuffling tool order and payload selection leaves
    order-independent statistics (phase coverage, sequence and payload entropy)
    largely intact, so its near-invariance is expected and is not a second agency
    result. Timing is the channel S1 actually perturbs.
    """
    a0, a1 = st0.get("auc"), st1.get("auc")
    ci1 = st1.get("auc_ci") or {}
    lo1, hi1 = ci1.get("lo"), ci1.get("hi")
    st_erosion = round(a0 - a1, 4) if (a0 is not None and a1 is not None) else None
    ta0, ta1 = t0.get("auc"), t1.get("auc")
    t_erosion = round(ta0 - ta1, 4) if (ta0 is not None and ta1 is not None) else None
    # The verbs are read from the sign of each erosion, not asserted: S0 to S1 is
    # a drop today on both channels, but a randomized arm that scored higher than
    # the deterministic one would make "a drop of -0.02" a falsehood
    # (RECH-PLAN-005). The magnitude is printed as an absolute value.
    def _move(erosion: float | None) -> tuple[str, str]:
        if erosion is None:
            return "changes by", "n/a"
        if erosion > 0:
            return "a drop of", f"{abs(erosion)}"
        if erosion < 0:
            return "a rise of", f"{abs(erosion)}"
        return "no change,", "0"
    st_word, st_mag = _move(st_erosion)
    t_word, t_mag = _move(t_erosion)
    t_verb = {"a drop of": "drops", "a rise of": "rises",
              "no change,": "holds at", "changes by": "changes by"}[t_word]
    reading = (
        f"The structural set separates the agent from the deterministic script at AUC "
        f"{a0} and from the randomized script at {a1} (95% CI [{lo1}, {hi1}]), {st_word} "
        f"{st_mag}. S1 is a weak control for this channel: it shuffles tool order and "
        f"payload selection, and the structural estimators are largely order-independent, "
        f"so the near-invariance is expected and is not a second agency result. It shows "
        f"only that the structural separation is not the deterministic script's rigidity. "
        f"The channel S1 actually perturbs is timing, which {t_verb} {t_mag} against "
        f"structure's {st_mag}; a control that generates novel structure rather than "
        f"shuffling a fixed repertoire, the adaptive rung, is what would test structure as "
        f"agency."
    )
    return {
        "struct_ai_vs_s0_auc": a0, "struct_ai_vs_s1_auc": a1,
        "struct_erosion": st_erosion, "timing_erosion": t_erosion,
        "reading": reading,
    }


def _adaptive_structural_verdict(st0: dict, st1: dict, st2: dict,
                                 t1: dict, t2: dict) -> dict:
    """Read the structural channel across the whole ladder, S0 -> S1 -> S2.

    S0 runs a fixed chain, S1 shuffles it, S2 chooses each tool from the
    responses. If the structural AUC is invariant across all three, the channel
    is not reading the script's sequencing at all, rigid, random or adaptive; it
    reads what the three scripted arms share and the agent does not, a fixed tool
    and payload repertoire. That is a construction property, provenance, not
    planning. The timing channel is held like S1 across S2, but S2's adaptive
    sessions are short, so its Hurst estimator often has too few gaps and the
    timing set can be unavailable for S2; the structural channel carries the rung.
    """
    a0, a1, a2 = st0.get("auc"), st1.get("auc"), st2.get("auc")
    ci2 = st2.get("auc_ci") or {}
    lo2, hi2 = ci2.get("lo"), ci2.get("hi")
    erosion = round(a0 - a2, 4) if (a0 is not None and a2 is not None) else None
    if not st2.get("available") or a2 is None:
        state, survives = "unavailable", None
        reading = (f"S2 structural set unavailable ({st2.get('reason')}); the "
                   f"adaptive rung cannot be read at this n.")
    elif lo2 is not None and lo2 > 0.6:
        state, survives = "survives", True
        reading = (f"The structural separation SURVIVES an adaptive non-LLM control: "
                   f"AI vs S2 AUC {a2} CI [{lo2}, {hi2}], against AI vs S0 {a0} and AI "
                   f"vs S1 {a1}. The structural AUC is essentially invariant across the "
                   f"deterministic, randomized and adaptive scripts, so the separation "
                   f"does not read the script's sequencing: an adaptive planner that "
                   f"varies its tool order from the responses, with no LLM, is told from "
                   f"the agent exactly as the rigid one was. What the three scripted arms "
                   f"share, and the agent does not, is a fixed tool and payload "
                   f"repertoire, which invites the reading that the structural channel "
                   f"separates on that construction vocabulary, a provenance property, "
                   f"rather than on planning. That reading is an inference from the "
                   f"invariance and is not identified here: all three arms draw from a "
                   f"repertoire written in advance, so none of them varies the one thing "
                   f"the inference blames. The arm that would identify it varies the "
                   f"vocabulary itself rather than the sequencing an adaptive script "
                   f"varies, and it is reported separately as the open-vocabulary "
                   f"control.")
    elif lo2 is None or lo2 <= 0.5:
        state, survives = "collapses", False
        reading = (f"The structural separation COLLAPSES against an adaptive non-LLM "
                   f"control: AI vs S2 AUC {a2} CI [{lo2}, {hi2}] no longer clears "
                   f"chance, against AI vs S0 {a0}. An adaptive script closes the "
                   f"structural gap, so that separation read the script's sequencing, "
                   f"which an adaptive non-LLM planner also varies, not the agent.")
    else:
        state, survives = "eroded", None
        reading = (f"The structural separation ERODES against an adaptive non-LLM "
                   f"control but does not collapse: AI vs S2 AUC {a2} CI [{lo2}, {hi2}] "
                   f"against AI vs S0 {a0}, a drop of {erosion}. Part of the structural "
                   f"signal is sequencing the adaptive script reproduces; a residual "
                   f"survives, and a larger arm is needed to resolve it.")
    if t2.get("auc") is None:
        timing_note = ("The timing set is unavailable for S2 (its adaptive sessions are "
                       "short, so the Hurst estimator has too few inter-action gaps), so "
                       "the timing consistency check could not be run; the adaptive rung "
                       "rests on the structural channel.")
    elif t1.get("auc") is not None:
        timing_note = (f"Timing AI vs S2 {t2.get('auc')} tracks AI vs S1 {t1.get('auc')}, "
                       f"as expected since S2 holds S1's pace: the move is in structure.")
    else:
        timing_note = None
    return {"struct_ai_vs_s0_auc": a0, "struct_ai_vs_s1_auc": a1,
            "struct_ai_vs_s2_auc": a2, "erosion_vs_s0": erosion,
            "state": state, "survives": survives, "reading": reading,
            "timing_consistency": timing_note}


def build_report(inputs: dict, **kw) -> dict:
    ai = inputs["ai"]
    c0 = _channels(ai, inputs["scripted_s0"], **kw)
    c1 = _channels(ai, inputs["scripted_s1"], **kw)
    t0, t1 = c0["timing_variance"], c1["timing_variance"]
    st0, st1 = c0["structural"], c1["structural"]
    report = {
        "_about": "PBQ1 adversarial ladder S0 -> S1 -> S2. Reruns the frozen "
                  "classifier against a randomized non-LLM script (S1) and, when "
                  "present, an adaptive non-LLM planner (S2), on two channels: the "
                  "timing-variance set (the agency reading) and the structural set. "
                  "S1 is a weak control for structure (order-independent estimators); "
                  "S2 is the control that generates novel structure, so it is the one "
                  "that tests the structural separation.",
        "_provenance": inputs.get("_provenance", {}),
        "timing_ai_vs_s0": t0,
        "timing_ai_vs_s1": t1,
        "structural_ai_vs_s0": st0,
        "structural_ai_vs_s1": st1,
        "verdict": _verdict(t0, t1),
        "structural_channel": _structural_reading(st0, st1, t0, t1),
    }
    # S2 is optional: the report reads before the adaptive study has run, and
    # gains its third rung once the scripted_s2 arm is pulled into the snapshot.
    s2_arm = inputs.get("scripted_s2")
    if s2_arm:
        c2 = _channels(ai, s2_arm, **kw)
        t2, st2 = c2["timing_variance"], c2["structural"]
        report["timing_ai_vs_s2"] = t2
        report["structural_ai_vs_s2"] = st2
        report["adaptive_structural"] = _adaptive_structural_verdict(st0, st1, st2, t1, t2)
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pull", action="store_true",
                    help="pull the scripted_s1 arm from the DB and write the snapshot")
    ap.add_argument("--db", default=None, help="sqlite path (default data/defensestack.db)")
    ap.add_argument("--inputs", type=Path, default=LADDER_INPUTS)
    ap.add_argument("--out", type=Path, default=LADDER_REPORT)
    ap.add_argument("--folds", type=int, default=DEFAULT_FOLDS)
    ap.add_argument("--repeats", type=int, default=DEFAULT_REPEATS)
    ap.add_argument("--permutations", type=int, default=DEFAULT_PERMUTATIONS)
    ap.add_argument("--bootstrap", type=int, default=DEFAULT_BOOTSTRAP)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.pull:
        db = Path(args.db) if args.db else (DATA_DIR / "defensestack.db")
        snap = pull(db)
        args.inputs.write_text(json.dumps(snap, indent=1), encoding="utf-8")
        print(f"wrote {args.inputs} | n_ai {snap['ai']['n']} "
              f"n_s0 {snap['scripted_s0']['n']} n_s1 {snap['scripted_s1']['n']} "
              f"n_s2 {snap.get('scripted_s2', {}).get('n', 0)}")
        return 0

    if not args.inputs.exists():
        print(f"ladder snapshot not found: {args.inputs} (run --pull on the VPS first)",
              file=sys.stderr)
        return 1
    inputs = json.loads(args.inputs.read_text(encoding="utf-8"))
    report = build_report(inputs, folds=args.folds, repeats=args.repeats,
                          permutations=args.permutations, bootstrap=args.bootstrap,
                          seed=args.seed)
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    rungs = ["timing_ai_vs_s0", "timing_ai_vs_s1",
             "structural_ai_vs_s0", "structural_ai_vs_s1"]
    if "timing_ai_vs_s2" in report:
        rungs += ["timing_ai_vs_s2", "structural_ai_vs_s2"]
    for k in rungs:
        r = report[k]
        ci = r.get("auc_ci") or {}
        print(f"  {k:22s} AUC {r['auc']} CI [{ci.get('lo')}, {ci.get('hi')}] "
              f"p {r.get('permutation_p')} (n {r.get('n_ai')}/{r.get('n_scripted')})")
    print()
    print(report["verdict"]["reading"])
    print()
    print(report["structural_channel"]["reading"])
    if "adaptive_structural" in report:
        print()
        print(report["adaptive_structural"]["reading"])
        tc = report["adaptive_structural"].get("timing_consistency")
        if tc:
            print(tc)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
