"""PBQ1 control: is the fingerprint the agent's, or the mission's?

Decomposes the variance of every shared behavioural feature over two factors,
the model id and the mission variant, and writes
data/pbq1_variance_report.json.

Read `eta_sq_adjusted`, never the raw `eta_sq`. Eta squared grows with the
number of levels for arithmetic reasons, so the 44-level model factor would
beat the 8-level mission factor on the raw value whatever the data said. The
adjustment subtracts each factor's own permutation null, which carries the same
level count and the same group sizes.

Usage:
    PYTHONPATH=. python scripts/pbq1_variance_decomposition.py [--permutations N]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from datetime import datetime  # noqa: E402

from analyzer import variance_decomposition as vd  # noqa: E402
from defensestack.database import _get_connection  # noqa: E402


def _serving_route(model: str | None) -> str:
    """Aggregator vs native serving, read only from the model id.

    OpenRouter is reached with a ``vendor/model`` slug, so a slash is a reliable
    marker; every native provider (Groq, Google, DeepSeek direct) uses a bare
    model name. This is the same-model-two-routes distinction: ``llama-3.1-8b-
    instant`` (Groq) and ``meta-llama/llama-3.1-8b-instruct`` (OpenRouter) are the
    same weights reached two ways. It does not try to name the specific native
    provider, which the committed config cannot recover for models the VPS added.
    """
    return "openrouter" if "/" in (model or "") else "native"


def _period(start_time: str | None, granularity: str = "week") -> str:
    """ISO-week (or month) bucket from the session start, a temporal-drift control.

    Returns "" when the stamp will not parse, so the row drops out of the factor
    rather than forming a junk level. Corpus stamps are "%Y-%m-%d %H:%M:%S" with
    an optional " UTC" suffix.
    """
    if not start_time:
        return ""
    stamp = start_time.strip().removesuffix(" UTC").strip()
    dt = None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S"):
        try:
            dt = datetime.strptime(stamp, fmt)
            break
        except ValueError:
            dt = None
    if dt is None:
        return ""
    if granularity == "month":
        return dt.strftime("%Y-%m")
    iso = dt.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}"


def load_rows() -> list[dict]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            "SELECT model, prompt_variant, metrics, start_time FROM sessions "
            "WHERE actor_type = 'ai_agent' AND metrics IS NOT NULL "
            "AND length(metrics) > 100 AND model IS NOT NULL AND model <> '' "
            "AND prompt_variant IS NOT NULL AND prompt_variant <> ''"
        ).fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="PBQ1 variance decomposition.")
    parser.add_argument("--permutations", type=int, default=vd.DEFAULT_PERMUTATIONS)
    parser.add_argument("--min-per-level", type=int, default=5)
    parser.add_argument("--period", choices=("week", "month"), default="week",
                        help="time bucket for the drift-control factor")
    parser.add_argument("--out", type=Path,
                        default=_ROOT / "data" / "pbq1_variance_report.json",
                        help="report path (set for a read-only regen off-tree)")
    args = parser.parse_args()

    rows = load_rows()
    # Two factors derived from fields already recorded, no new data collected:
    #   serving_route  aggregator (OpenRouter slug) vs native provider,
    #   period         the ISO week the session ran, a temporal-drift control.
    for r in rows:
        r["serving_route"] = _serving_route(r.get("model"))
        r["period"] = _period(r.get("start_time"), args.period)

    report = vd.decompose(
        rows,
        factor_keys=("model", "prompt_variant", "serving_route", "period"),
        iterations=args.permutations,
        min_per_level=args.min_per_level,
    )
    report["question"] = (
        "PBQ1 control: does the behavioural signature belong to the model, the "
        "mission, the serving route, or the period the agent ran in?"
    )
    report["period_granularity"] = args.period
    report["factor_note"] = (
        "serving_route (openrouter vs native) and period are confound controls, "
        "not factors independent of model: each model has exactly one route, and "
        "providers were not used evenly across weeks, so route and period share "
        "variance with model. eta_sq_adjusted still answers 'how much of a "
        "feature's spread this factor alone explains against its own null', but "
        "the factors are not orthogonal and their shares do not sum to one."
    )

    out_path = args.out
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    if report.get("available"):
        print(
            f"PBQ1 variance: n={report['n_sessions']} "
            f"features={report['n_features']} "
            f"dominant={report['dominant_factor']}"
        )
        for factor, block in report["summary"].items():
            print(
                f"  {factor:16} levels={block['n_levels']:3} "
                f"mean_adj={block['mean_eta_sq_adjusted']} "
                f"max_adj={block['max_eta_sq_adjusted']} "
                f"features_above_null={block['features_above_null_p95']}"
                f"/{report['n_features']}"
            )
            print(f"  {'':16} top: {', '.join(block['top_features'][:5])}")
    else:
        print(f"PBQ1 variance unavailable: {report.get('reason')}")
    print(f"Report written to {out_path}")


if __name__ == "__main__":
    main()
