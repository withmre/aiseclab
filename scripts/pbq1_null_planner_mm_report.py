"""Score the agent against the MULTI-MODEL null-planner arm (R11c) on timing.

R11b left one confound open: its null-planner used a single API model, so the
surviving length-matched separation (agent vs null-planner AUC 0.7694) could be a
real non-serving residual, or simply that one model's inference latency differing
from the corpus's model mix. This arm spans several distinct API models. The
analysis is R11b's, via build_report; the added question, answered in
``confound_check``, is whether the residual survives a multi-model serving mix.

    PYTHONPATH=. python scripts/pbq1_null_planner_mm_report.py
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from project_paths import DATA_DIR  # noqa: E402
from scripts.pbq1_null_planner_report import build_report  # noqa: E402

H2 = DATA_DIR / "pbq1_h2_inputs.json"
MM = DATA_DIR / "pbq1_null_planner_mm_inputs.json"
MONO = DATA_DIR / "pbq1_null_planner_report.json"
OUT = DATA_DIR / "pbq1_null_planner_mm_report.json"


def _lm(report: dict) -> dict:
    return report.get("timing_ai_vs_null_length_matched") or {}


def confound_check(mm_lm: dict, mono_lm: dict) -> dict:
    """Read the confound off the length-matched multi-model timing AUC.

    The single-model R11b figure survived at 0.7694 but could not separate a real
    residual from the one model's latency. If the multi-model arm still separates,
    the single-model explanation is ruled out; if it collapses, the residual was
    that artifact and the channel reads the serving path (provenance)."""
    ci = mm_lm.get("auc_ci") or {}
    lo, hi, auc = ci.get("lo"), ci.get("hi"), mm_lm.get("auc")
    mono_auc = mono_lm.get("auc")
    if lo is None:
        return {"state": "unavailable", "mm_length_matched_auc": auc,
                "mono_length_matched_auc": mono_auc,
                "reading": "Multi-model timing set unavailable."}
    if lo > 0.6:
        state = "residual_survives_multi_model"
        reading = (
            f"The length-matched timing separation SURVIVES a multi-model serving mix: "
            f"AI vs multi-model null-planner AUC {auc}, 95% CI [{lo}, {hi}] (single-model "
            f"R11b was {mono_auc}). Spanning several API model families does not collapse "
            f"the residual, so it is not one model's latency: the single-model confound is "
            f"ruled out. What the fixed script still fails to reproduce is a real timing "
            f"signal; its mechanism (agent planning load versus a residual model-mix "
            f"difference from the corpus) stays unidentified, but a single-model artifact "
            f"is no longer a candidate.")
    elif lo <= 0.5:
        state = "residual_was_single_model"
        reading = (
            f"The length-matched timing separation COLLAPSES under a multi-model serving "
            f"mix: AI vs multi-model null-planner AUC {auc}, 95% CI [{lo}, {hi}] no longer "
            f"excludes chance (single-model R11b was {mono_auc}). R11b's surviving residual "
            f"was largely that one model's latency: across model families the timing channel "
            f"cannot tell a serving-matched non-agent from the agent. The channel reads the "
            f"serving path, which is provenance, not agency.")
    else:
        state = "residual_weakens"
        reading = (
            f"The length-matched timing separation WEAKENS under a multi-model mix without a "
            f"clean collapse: AI vs multi-model null-planner AUC {auc}, 95% CI [{lo}, {hi}] "
            f"(single-model R11b was {mono_auc}). Much of R11b's residual was the single-model "
            f"artifact; the diminished, underpowered remainder is neither a clean survival nor "
            f"a clean collapse.")
    return {"state": state, "mm_length_matched_auc": auc,
            "mono_length_matched_auc": mono_auc, "reading": reading}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if not H2.exists() or not MM.exists():
        print(f"need {H2.name} and {MM.name}; run run_null_planner_mm.py first",
              file=sys.stderr)
        return 1

    mm_doc = json.loads(MM.read_text(encoding="utf-8"))
    ai = json.loads(H2.read_text(encoding="utf-8"))["ai"]
    mm_arm = mm_doc["null_planner_mm"]
    prov = mm_doc.get("_provenance", {})
    report = build_report(ai, mm_arm)

    mono_lm = _lm(json.loads(MONO.read_text(encoding="utf-8"))) if MONO.exists() else {}
    report["confound_check"] = confound_check(_lm(report), mono_lm)
    report["models"] = prov.get("models")
    report["sessions_kept_by_model"] = prov.get("sessions_kept_by_model")
    report["_provenance"] = {
        "ai": "data/pbq1_h2_inputs.json (frozen agent arm)",
        "null_planner_mm": "data/pbq1_null_planner_mm_inputs.json",
        "mono_reference": "data/pbq1_null_planner_report.json (R11b single-model)",
        "generated": datetime.now(timezone.utc).date().isoformat(),
    }
    args.out.write_text(json.dumps(report, indent=1) + "\n", encoding="utf-8")
    print("wrote", args.out)
    t = report["timing_ai_vs_null_length_matched"]
    ci = t.get("auc_ci") or {}
    print(f"  timing AI-vs-mm-null (length-matched) AUC {t.get('auc')} "
          f"CI [{ci.get('lo')}, {ci.get('hi')}] (n {t.get('n_ai')}/{t.get('n_null')})")
    print()
    print(report["confound_check"]["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
