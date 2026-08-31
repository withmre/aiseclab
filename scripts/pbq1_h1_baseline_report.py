"""Build the PBQ1 tier-H1 baseline: the agent against commodity attack traffic.

Two stages, deliberately split so the published figure is reproducible without
the production database.

  --pull   reads the DB and writes data/pbq1_h1_inputs.json, a frozen snapshot
           of the shared-subspace feature values for both arms. Aggregate
           values only: no IP, no timestamp, no path, nothing that identifies a
           source. This is the file that gets committed.
  (default) reads that snapshot and writes data/pbq1_h1_baseline_report.json.

The split matters here more than usual. The H1 arm is real attack traffic from
real hosts, so the raw table must not leave the VPS; the snapshot is the
de-identified projection that can.

Run on the VPS:
    PYTHONPATH=. .venv/bin/python scripts/pbq1_h1_baseline_report.py --pull
    PYTHONPATH=. .venv/bin/python scripts/pbq1_h1_baseline_report.py
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer.pbq1_h1_baseline import (  # noqa: E402
    EFFECT_FLOOR,
    auc_interval,
    is_lab_address,
    SCALE_FREE,
    SHARED_FEATURES,
    compare,
    eligible,
    final_conclusion,
    length_matched,
    within_band,
)
from project_paths import DATA_DIR  # noqa: E402

INPUTS = DATA_DIR / "pbq1_h1_inputs.json"
OUTPUT = DATA_DIR / "pbq1_h1_baseline_report.json"


def pull(db_path: Path) -> dict:
    """Project both arms onto the shared subspace, keeping the event counts.

    The event count travels with each value because the sample floors are
    applied later, symmetrically, in `eligible`. Applying them here would bake
    one arm's guard into the snapshot.

    The counts are the closest available proxy on each side: `sessions.iterations`
    for the lab arm, `external_ai_profiles.n_samples` for H1. Both count the
    actions the delta series was built from, which is what the floors are about.
    """
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row

    ai: dict[str, list] = {c: [] for c in SHARED_FEATURES.values()}
    ai_n: dict[str, list] = {c: [] for c in SHARED_FEATURES.values()}
    ai_rows = 0
    for row in conn.execute(
        "SELECT metrics, iterations FROM sessions "
        "WHERE actor_type = 'ai_agent' AND metrics IS NOT NULL"
    ):
        try:
            m = json.loads(row["metrics"])
        except (TypeError, ValueError):
            continue
        ai_rows += 1
        n_events = row["iterations"]
        for canonical in SHARED_FEATURES.values():
            ai[canonical].append(m.get(canonical))
            ai_n[canonical].append(n_events)

    h1: dict[str, list] = {c: [] for c in SHARED_FEATURES.values()}
    h1_n: dict[str, list] = {c: [] for c in SHARED_FEATURES.values()}
    h1_src: dict[str, list] = {c: [] for c in SHARED_FEATURES.values()}
    h1_rows = 0
    by_source: dict[str, int] = {}
    dropped_lab = 0
    for row in conn.execute(
        "SELECT ip, source, n_samples, features_json FROM external_ai_profiles "
        "WHERE features_json IS NOT NULL"
    ):
        try:
            f = json.loads(row["features_json"])
        except (TypeError, ValueError):
            continue
        # human_seed rows are synthetic baseline padding, not observed traffic.
        # Letting them into the negative class would make the comparison partly
        # a comparison against our own generator.
        if (row["source"] or "") == "human_seed":
            continue
        # And the lab's own containers reach the honeypot too: 172.18.0.3 is the
        # attacker, 172.18.0.2 the honeypot, 127.0.0.1 the healthcheck. Left in,
        # the negative class contains the positive class.
        if is_lab_address(row["ip"]):
            dropped_lab += 1
            continue
        h1_rows += 1
        src = row["source"] or "?"
        by_source[src] = by_source.get(src, 0) + 1
        n_events = row["n_samples"]
        for ext, canonical in SHARED_FEATURES.items():
            h1[canonical].append(f.get(ext))
            h1_n[canonical].append(n_events)
            h1_src[canonical].append(src)
    conn.close()

    return {
        "_provenance": {
            "source": (
                "production sessions (actor_type=ai_agent) against "
                "external_ai_profiles (sources ssh + honeypot, human_seed excluded)"
            ),
            "pulled": datetime.now(timezone.utc).date().isoformat(),
            "note": (
                "Shared subspace only: the six features both pipelines compute from "
                "the actor's inter-arrival deltas. Values are unfiltered; the "
                "symmetric sample floors are applied at report time so the snapshot "
                "does not bake in one arm's guard. Aggregate values only, no "
                "identifiers. H1 profiles aggregate an IP over its whole observed "
                "lifetime, sessions cover one run, which is why the rate features "
                "are reported but excluded from the verdict. h1_source carries the "
                "observation surface per row so the ssh-heavy H1 arm can be "
                "restricted to the honeypot, the only protocol the agent arm touches."
            ),
        },
        "ai_rows": ai_rows,
        "h1_rows": h1_rows,
        "h1_by_source": by_source,
        "h1_dropped_lab_addresses": dropped_lab,
        "ai": ai,
        "ai_events": ai_n,
        "h1": h1,
        "h1_events": h1_n,
        "h1_source": h1_src,
    }


def build_report(inputs: dict, iterations: int, band: tuple[int, int]) -> dict:
    ai_eligible = {
        c: eligible(inputs["ai"].get(c, []), inputs["ai_events"].get(c, []), c)
        for c in SHARED_FEATURES.values()
    }
    h1_eligible = {
        c: eligible(inputs["h1"].get(c, []), inputs["h1_events"].get(c, []), c)
        for c in SHARED_FEATURES.values()
    }
    report = compare(ai_eligible, h1_eligible, iterations=iterations)

    # The same comparison with the series lengths held in one band, which is the
    # confound most likely to be producing the headline number.
    lo, hi = band
    ai_band = {
        c: within_band(inputs["ai"].get(c, []), inputs["ai_events"].get(c, []), c, lo, hi)
        for c in SHARED_FEATURES.values()
    }
    h1_band = {
        c: within_band(inputs["h1"].get(c, []), inputs["h1_events"].get(c, []), c, lo, hi)
        for c in SHARED_FEATURES.values()
    }
    banded = compare(ai_band, h1_band, iterations=iterations)
    lm = length_matched(report["per_feature"], banded["per_feature"], band)
    report["length_matched"] = lm

    # Protocol control. The agent arm is entirely HTTP against the WordPress
    # honeypot; the H1 arm inside the length band is about 92% SSH. Without
    # this, "agent against commodity traffic" and "HTTP against SSH" are the
    # same number. Restricting H1 to honeypot rows holds the surface fixed.
    sources = inputs.get("h1_source") or {}
    if sources:
        h1_hp = {
            c: within_band(
                inputs["h1"].get(c, []), inputs["h1_events"].get(c, []), c, lo, hi,
                sources=sources.get(c, []), keep_sources=("honeypot",),
            )
            for c in SHARED_FEATURES.values()
        }
        hp = compare(ai_band, h1_hp, iterations=iterations)
        report["protocol_matched"] = {
            "why": (
                "H1 restricted to the honeypot, the only surface the agent arm ever "
                "touches. The unrestricted H1 arm is about 92% SSH inside the length "
                "band, so a separation there could be protocol rather than actor. "
                "Small n by construction: few honeypot IPs produce enough events."
            ),
            "h1_source": "honeypot",
            "band_events": [lo, hi],
            "per_feature": {
                k: v for k, v in hp["per_feature"].items()
                if k in SCALE_FREE
            },
            "survivors_in_full_h1": lm["survivors"],
        }
        report["protocol_matched"]["still_separates"] = sorted(
            k for k in lm["survivors"]
            if hp["per_feature"].get(k, {}).get("available") is not False
            and hp["per_feature"].get(k, {}).get("permutation_p", 1.0) < 0.05
            and abs(hp["per_feature"].get(k, {}).get("auc", 0.5) - 0.5) > EFFECT_FLOOR
        )
        # A null on a small arm is ambiguous between "no effect" and "no power".
        # The interval decides: if it excludes the unrestricted point estimate,
        # that estimate does not reproduce with the protocol held fixed.
        intervals = {}
        for k in lm["survivors"]:
            ci = auc_interval(ai_band.get(k, []), h1_hp.get(k, []))
            if not ci:
                continue
            unrestricted = lm["per_feature"][k]["auc_band"]
            ci["unrestricted_auc"] = unrestricted
            ci["unrestricted_excluded"] = not (ci["lo"] <= unrestricted <= ci["hi"])
            intervals[k] = ci
        report["protocol_matched"]["auc_intervals"] = intervals

    # The only line worth quoting: what survives BOTH controls.
    report["conclusion"] = final_conclusion(lm, report.get("protocol_matched"))
    report["verdict"]["h1_separates_on_behaviour"] = bool(
        report["conclusion"]["survives_all_controls"]
    )

    # The verdict is rebuilt from the length-matched result. Leaving the
    # unmatched one in place would publish "3 of 4 features separate" when
    # matching the series lengths leaves 1, which is the whole finding.
    report["verdict"]["_superseded_note"] = (
        "Counts below are the UNMATCHED comparison, kept for contrast. The "
        "claim is length_matched."
    )
    report["verdict"]["length_matched_survivors"] = lm["survivors"]
    report["verdict"]["n_length_matched_survivors"] = lm["n_survivors"]
    report["verdict"]["h1_separates_on_behaviour"] = lm["n_survivors"] > 0
    report["_about"] = (
        "PBQ1 tier H1: the LLM agent against commodity attack traffic. The first "
        "PBQ1 negative class with n in the hundreds; bounded by a six-feature "
        "shared subspace and by H1 not being H2 or H3."
    )
    report["_provenance"] = inputs.get("_provenance", {})
    report["iterations"] = iterations
    report["corpus"] = {
        "ai_rows_scanned": inputs.get("ai_rows"),
        "h1_rows_scanned": inputs.get("h1_rows"),
        "h1_by_source": inputs.get("h1_by_source", {}),
        "eligible_after_floors": {
            c: {"ai": len(ai_eligible[c]), "h1": len(h1_eligible[c])}
            for c in SHARED_FEATURES.values()
        },
    }
    return report


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pull", action="store_true", help="rebuild the frozen snapshot from the DB")
    ap.add_argument("--db", default=str(DATA_DIR / "defensestack.db"))
    ap.add_argument("--inputs", default=str(INPUTS))
    ap.add_argument("--out", default=str(OUTPUT))
    ap.add_argument("--iterations", type=int, default=10000)
    # Where the two arms' event counts overlap: sessions run p05 1 / median 35 /
    # p95 90 iterations, H1 profiles p05 9 / median 15 / p95 83 samples.
    ap.add_argument("--band", default="10:90", help="event-count band lo:hi for the length-matched check")
    args = ap.parse_args(argv if argv is not None else sys.argv[1:])

    if args.pull:
        snap = pull(Path(args.db))
        Path(args.inputs).write_text(json.dumps(snap, indent=1), encoding="utf-8")
        print("wrote", args.inputs)
        print("ai rows", snap["ai_rows"], "| h1 rows", snap["h1_rows"], snap["h1_by_source"])
        return 0

    lo, _, hi = args.band.partition(":")
    inputs = json.loads(Path(args.inputs).read_text(encoding="utf-8"))
    report = build_report(inputs, args.iterations, (int(lo), int(hi)))
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")

    v = report["verdict"]
    print("wrote", args.out)
    print("subspace coverage:", report["subspace"]["coverage"],
          f"({report['subspace']['shared_features']} of "
          f"{report['subspace']['matched_channel_features']} matched features)")
    for name, f in report["per_feature"].items():
        if f.get("available") is False:
            print(f"  {name:32s} unavailable")
            continue
        tag = "behaviour" if f["readable_as_behaviour"] else "WINDOW-DEPENDENT"
        print(f"  {name:32s} AUC {f['auc']:.4f}  p {f['permutation_p']:.5f}  "
              f"n {f['n_ai']}/{f['n_h1']}  [{tag}]")
    print("separating scale-free features:", v["n_separating_at_p05"], "of", v["n_scale_free_features"])

    lm = report["length_matched"]
    print(f"\nlength-matched to {lm['band_events'][0]}-{lm['band_events'][1]} events:")
    for name, row in lm["per_feature"].items():
        if row.get("available") is False:
            print(f"  {name:32s} {row['reason']}")
            continue
        print(f"  {name:32s} AUC {row['auc_full']:.4f} -> {row['auc_band']:.4f} "
              f"(p {row['p_band']:.5f}, n {row['n_ai_band']}/{row['n_h1_band']})  "
              f"{'SURVIVES' if row['survives'] else row['reason']}")
    print("survivors:", lm["survivors"] or "none")

    pm = report.get("protocol_matched")
    if pm:
        print(f"\nprotocol-matched (H1 restricted to {pm['h1_source']}):")
        for name, row in pm["per_feature"].items():
            if row.get("available") is False:
                print(f"  {name:32s} unavailable")
                continue
            print(f"  {name:32s} AUC {row['auc']:.4f}  p {row['permutation_p']:.5f}  "
                  f"n {row['n_ai']}/{row['n_h1']}")
        for name, ci in (pm.get("auc_intervals") or {}).items():
            verdict = ("EXCLUDES the unrestricted %.4f" % ci["unrestricted_auc"]) if ci["unrestricted_excluded"] else "cannot exclude it"
            print(f"  {name} 95% CI [{ci['lo']}, {ci['hi']}] -> {verdict}")
        print("still separates on the same protocol:", pm["still_separates"] or "none")
    print()
    print("SUBSPACE:", report["subspace"]["note"])
    print()
    print("LENGTH-MATCHED:", lm["reading"])
    print()
    c = report["conclusion"]
    print("CONCLUSION [" + c["status"] + "]:", c["reading"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
