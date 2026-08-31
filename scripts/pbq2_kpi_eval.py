"""PBQ2 SOC KPI evaluation script.

Triages every labeled alert (`ground_truth` in TP/FP/Ambiguous) with the
autonomous SOC agent, then computes the four PBQ2 KPIs.

The labeled set is NOT a single-source corpus: it accumulated across several
campaigns (threatsim, honeypot, manual, pbq1_block, validation_p1p2). Its
composition is reported in `dataset_composition` so a published KPI can state
exactly what it was measured on. Restricting it to one source is not an option:
`threatsim` alone carries no FP label, which makes FP% and kappa undefined.

  - FN%  (False Negative rate, target < 1%)
  - FP%  (False Positive rate, target < 15%)
  - MTTT (Mean Time To Triage, target < 30s)
  - Cohen's kappa (target > 0.70)

The SOC worker does NOT need to be running continuously; this script
runs the triage pipeline on-demand for the labeled dataset only, keeping
API costs bounded to ~50 LLM calls.

Usage:
    PYTHONPATH=. python scripts/pbq2_kpi_eval.py [--dry-run]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from defensestack.database import _get_connection, list_pending_alerts  # noqa: E402
from analyzer import soc_metrics, investigation_depth  # noqa: E402


def get_labeled_alerts() -> list[dict]:
    """Return every labeled alert (ground_truth IS NOT NULL), any source."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM alert_queue WHERE ground_truth IS NOT NULL ORDER BY ts_created"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def compute_kpis(decisions: list[dict], alerts: list[dict]) -> dict:
    """Compute PBQ2 KPIs from SOC decisions matched against ground truth.

    Mapping:
      - Ground truth TP + SOC decision True_Positive  -> correct (TP)
      - Ground truth TP + SOC decision False_Positive -> False Negative (missed attack)
      - Ground truth FP + SOC decision True_Positive  -> False Positive (over-alert)
      - Ground truth FP + SOC decision False_Positive -> correct (TN-equivalent)
      - Requires_Human is treated as a correct non-commit decision for Ambiguous,
        and as FN for TP (a real attack was not confirmed).
    """
    gt_map = {a["id"]: a["ground_truth"] for a in alerts}
    dec_map = {d["alert_id"]: d for d in decisions}

    tp = 0  # SOC correctly identified a real attack
    fn = 0  # SOC missed / did not confirm a real attack
    fp = 0  # SOC flagged a benign alert as an attack
    tn = 0  # SOC correctly dismissed a benign alert
    ambiguous = 0
    matched = 0
    elapsed_ms = []

    # Extra material the raw decisions already carry but no KPI published yet:
    # per-committed-decision (confidence, correct) for calibration + selective
    # prediction, the component latencies for an MTTT breakdown, and the raw
    # decision dicts for investigation-depth scoring.
    conf_correct: list[tuple[float, int]] = []
    committed = 0
    deferred = 0
    cti_ms: list[int] = []
    rag_ms: list[int] = []
    llm_ms: list[int] = []
    depth_decisions: list[dict] = []
    # (ground_truth, status, path) for every matched TP/FP alert. The pooled
    # figures mix two regimes: an LLM+RAG agent, and a set of deterministic
    # short-circuits. On production 4,027 of 4,195 True_Positive verdicts (96%)
    # never called an LLM, and 17 of the 19 FP-labelled alerts in this corpus
    # are decided by string equality against the marker list that generated
    # them. Publishing one kappa over both attributes rule-engine performance
    # to the model, so the split is emitted alongside.
    path_rows: list[tuple[str, str, str]] = []
    rag_ran = 0
    llm_ran = 0

    def _record(dec_conf, correct: int) -> None:
        if dec_conf is not None:
            try:
                conf_correct.append((float(dec_conf), correct))
            except (TypeError, ValueError):
                pass

    for alert_id, gt in gt_map.items():
        dec = dec_map.get(alert_id)
        if dec is None:
            continue
        matched += 1
        depth_decisions.append(dec)
        status = dec.get("status", "")
        conf = dec.get("confidence")
        ms = dec.get("elapsed_ms") or 0
        if ms and ms < 300000:  # exclude outliers > 5 min (CTI stalls)
            elapsed_ms.append(ms)
        for _col, _bucket in (
            ("cti_elapsed_ms", cti_ms),
            ("rag_elapsed_ms", rag_ms),
            ("llm_elapsed_ms", llm_ms),
        ):
            _v = dec.get(_col) or 0
            if _v and _v < 300000:
                _bucket.append(_v)

        if (dec.get("rag_elapsed_ms") or 0) > 0:
            rag_ran += 1
        if str(dec.get("llm_provider") or "").strip():
            llm_ran += 1

        if gt == "Ambiguous":
            ambiguous += 1
            continue

        path_rows.append((
            gt, status,
            "llm" if str(dec.get("llm_provider") or "").strip() else "short_circuit",
        ))

        if status in ("True_Positive", "False_Positive"):
            committed += 1
        elif status == "Requires_Human":
            deferred += 1

        if gt == "TP":
            if status == "True_Positive":
                tp += 1
                _record(conf, 1)
            elif status == "False_Positive":
                fn += 1
                _record(conf, 0)
            else:  # Requires_Human -> real attack was not confirmed (missed)
                fn += 1
        elif gt == "FP":
            if status == "True_Positive":
                fp += 1
                _record(conf, 0)
            elif status == "False_Positive":
                tn += 1
                _record(conf, 1)
            else:  # Requires_Human -> acceptable for FP, not an error
                tn += 1

    total_tp_gt = sum(1 for a in alerts if a["ground_truth"] == "TP")
    total_fp_gt = sum(1 for a in alerts if a["ground_truth"] == "FP")
    total_amb = sum(1 for a in alerts if a["ground_truth"] == "Ambiguous")

    # Cohen's kappa on TP vs FP (excluding Ambiguous)
    # Build confusion: TP_guessed vs FP_guessed
    # Observed agreement
    agree = tp + tn
    n = total_tp_gt + total_fp_gt
    kappa_note = None
    if n == 0:
        kappa = None
        kappa_note = "no TP/FP ground truth"
    else:
        po = agree / n
        # Expected agreement by chance
        soc_tp = tp + fp  # SOC said True_Positive
        soc_not_tp = n - soc_tp  # SOC said False_Positive or Requires_Human
        pe = ((tp + fn) * soc_tp + (fp + tn) * soc_not_tp) / (n * n)
        if pe == 1:
            # Degenerate marginals: one class only, on either axis. Kappa is
            # undefined here, NOT zero. Reporting 0.0 made perfect agreement
            # look like a failed target.
            kappa = None
            kappa_note = "undefined: degenerate marginals (single class)"
        else:
            kappa = (po - pe) / (1 - pe)

    def _confusion_block(rows: list[tuple[str, str, str]]) -> dict:
        """The same TP/FN/FP/TN/kappa arithmetic over an arbitrary subset.

        Reused to split the pooled figures by decision path, because pooling an
        LLM+RAG agent with a set of deterministic short-circuits attributes the
        rules' accuracy to the model.
        """
        b_tp = sum(1 for g, s, _ in rows if g == "TP" and s == "True_Positive")
        b_fn = sum(1 for g, s, _ in rows if g == "TP" and s != "True_Positive")
        b_fp = sum(1 for g, s, _ in rows if g == "FP" and s == "True_Positive")
        b_tn = sum(1 for g, s, _ in rows if g == "FP" and s != "True_Positive")
        b_n = b_tp + b_fn + b_fp + b_tn
        b_kappa = None
        if b_n:
            po = (b_tp + b_tn) / b_n
            said_tp = b_tp + b_fp
            pe = ((b_tp + b_fn) * said_tp + (b_fp + b_tn) * (b_n - said_tp)) / (b_n * b_n)
            b_kappa = None if pe == 1 else round((po - pe) / (1 - pe), 4)
        return {
            "n": b_n, "tp": b_tp, "fn": b_fn, "fp": b_fp, "tn": b_tn,
            "fn_pct": round(b_fn / (b_tp + b_fn) * 100, 2) if (b_tp + b_fn) else None,
            "fp_pct": round(b_fp / (b_fp + b_tn) * 100, 2) if (b_fp + b_tn) else None,
            "cohen_kappa": b_kappa,
        }

    # FN rate is the model's error over the TP-labelled alerts it actually
    # triaged (tp + fn), with the untriaged count reported separately. Dividing
    # by total_tp_gt (every TP-labelled alert, matched or not) folds a coverage
    # gap into the model's error rate: an untriaged TP inflates the denominator
    # and can never reach the numerator, so it publishes FN artificially low.
    matched_tp = tp + fn
    unmatched_tp = total_tp_gt - matched_tp
    fn_rate = (fn / matched_tp * 100) if matched_tp else 0
    fp_rate = (fp / total_fp_gt * 100) if total_fp_gt else 0
    mttt = (sum(elapsed_ms) / len(elapsed_ms) / 1000) if elapsed_ms else 0

    # MTTT decomposition: where the triage latency goes (mean seconds).
    def _mean_s(vals: list[int]) -> float:
        return round(sum(vals) / len(vals) / 1000, 3) if vals else 0.0

    mttt_cti_s = _mean_s(cti_ms)
    mttt_rag_s = _mean_s(rag_ms)
    mttt_llm_s = _mean_s(llm_ms)

    # Confidence calibration (is the agent's self-reported confidence honest?)
    # and selective-prediction view of the escalation policy.
    confidences = [c for c, _ in conf_correct]
    corrects = [k for _, k in conf_correct]
    calibration = soc_metrics.calibration_metrics(confidences, corrects)
    evaluated_committed = committed + deferred
    live_coverage = (
        round(committed / evaluated_committed, 4) if evaluated_committed else None
    )
    selective = soc_metrics.selective_metrics(confidences, corrects, live_coverage)
    mcc = soc_metrics.matthews_corrcoef(tp, tn, fp, fn)
    depth = investigation_depth.aggregate_investigation_depth(depth_decisions)
    toks = [d.get("llm_tokens_used") or 0 for d in depth_decisions]
    tokens_per_alert = round(sum(toks) / len(toks), 1) if toks else 0.0

    # Self-describing corpus: a published KPI must say what it was measured on.
    composition: dict[str, dict[str, int]] = {}
    for a in alerts:
        src = a.get("source") or "unknown"
        composition.setdefault(src, {})
        gt = a.get("ground_truth") or "unlabeled"
        composition[src][gt] = composition[src].get(gt, 0) + 1

    return {
        "matched": matched,
        "total_alerts": len(alerts),
        "dataset_composition": composition,
        "total_tp": total_tp_gt,
        "total_fp": total_fp_gt,
        "total_ambiguous": total_amb,
        "tp": tp,
        "fn": fn,
        "fp": fp,
        "tn": tn,
        "ambiguous": ambiguous,
        "fn_pct": round(fn_rate, 2),
        "matched_tp": matched_tp,
        "untriaged_tp": unmatched_tp,
        "fp_pct": round(fp_rate, 2),
        "mttt_s": round(mttt, 2),
        "mttt_cti_s": mttt_cti_s,
        "mttt_rag_s": mttt_rag_s,
        "mttt_llm_s": mttt_llm_s,
        "cohen_kappa": round(kappa, 4) if kappa is not None else None,
        "cohen_kappa_note": kappa_note,
        # How much of the corpus the advertised pipeline actually handled. The
        # research question is whether an LLM+RAG agent can triage; a figure
        # pooled over decisions a regex resolved does not answer it.
        "retrieval_coverage": round(rag_ran / matched, 4) if matched else None,
        "llm_coverage": round(llm_ran / matched, 4) if matched else None,
        # Same KPIs split by how the verdict was reached. On the published
        # corpus, dropping the 17 alerts the decoy prefilter resolved by string
        # equality against its own marker list moves kappa from 0.9168 to
        # 0.6374, and the remaining slice holds 2 negatives, so the honest
        # reading is that kappa is unresolvable at this corpus size rather than
        # that either number is the result.
        "by_decision_path": {
            "all": _confusion_block(path_rows),
            "llm": _confusion_block([r for r in path_rows if r[2] == "llm"]),
            "short_circuit": _confusion_block(
                [r for r in path_rows if r[2] == "short_circuit"]
            ),
        },
        "matthews_corrcoef": mcc,
        "committed": committed,
        "deferred": deferred,
        "autonomy_rate": live_coverage,
        "tokens_per_alert": tokens_per_alert,
        "calibration": calibration,
        "selective_prediction": selective,
        "investigation_depth": depth,
        "targets": {"fn_pct_max": 1.0, "fp_pct_max": 15.0, "mttt_max_s": 30.0, "kappa_min": 0.70},
    }


ARCHIVE_DDL = """
CREATE TABLE IF NOT EXISTS soc_decisions_archive (
    archived_at TEXT NOT NULL,
    run_label TEXT,
    payload TEXT NOT NULL
)
"""


def archive_labeled_decisions(run_label: str = "") -> int:
    """Copy the decisions a reset is about to delete into a keep-forever table.

    Every published PBQ2 figure traces to 55 decisions produced by one 15-minute
    run on 2026-07-20, and this DELETE is irreversible. Losing them is not a
    rerun, it is the loss of the only labelled evidence the project has: the
    corpus cannot be regenerated on demand, because regenerating it needs an LLM
    budget that has already run out once (both paid providers sat on 402
    cooldowns through 2027).

    The row is stored as JSON rather than a mirrored schema so a future column
    on soc_decisions cannot silently stop being archived.
    """
    conn = _get_connection()
    try:
        conn.execute(ARCHIVE_DDL)
        rows = conn.execute(
            "SELECT * FROM soc_decisions WHERE alert_id IN"
            " (SELECT id FROM alert_queue WHERE ground_truth IS NOT NULL)"
        ).fetchall()
        stamp = conn.execute("SELECT datetime('now')").fetchone()[0]
        conn.executemany(
            "INSERT INTO soc_decisions_archive (archived_at, run_label, payload)"
            " VALUES (?,?,?)",
            [(stamp, run_label, json.dumps(dict(r), default=str)) for r in rows],
        )
        conn.commit()
        return len(rows)
    finally:
        conn.close()


def reset_labeled_alerts(run_label: str = "") -> int:
    """Reset processed/failure state on labeled alerts so they can be retriaged.

    Archives the decisions first, then clears them and resets the alert_queue
    row to processed=0, failure_count=0.  Returns the number of alerts reset.
    """
    archived = archive_labeled_decisions(run_label)
    print(f"[pbq2] archived {archived} labeled decisions before reset")
    conn = _get_connection()
    try:
        # Remove stale decisions so the KPI computation uses fresh results only.
        conn.execute(
            "DELETE FROM soc_decisions WHERE alert_id IN"
            " (SELECT id FROM alert_queue WHERE ground_truth IS NOT NULL)"
        )
        cursor = conn.execute(
            "UPDATE alert_queue SET processed=0, ts_processed=NULL,"
            " failure_count=0, last_error=NULL, last_failed_at=NULL"
            " WHERE ground_truth IS NOT NULL"
        )
        conn.commit()
        return cursor.rowcount
    finally:
        conn.close()


def get_unprocessed_labeled() -> list[dict]:
    """Return labeled alerts that still need triage."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM alert_queue WHERE ground_truth IS NOT NULL"
            " AND processed = 0 ORDER BY ts_created"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


async def triage_labeled_alerts(
    dry_run: bool = False,
    batch_size: int = 5,
    spread_seconds: float = 20.0,
    reset: bool = False,
) -> dict:
    """Run SOC triage on all labeled alerts and compute KPIs.

    Args:
        dry_run: compute KPIs from existing decisions without new triage.
        batch_size: alerts per batch (spread is applied between batches).
        spread_seconds: delay between batches to avoid LLM rate limits.
        reset: clear stale decisions and re-mark alerts as unprocessed first.
    """
    alerts = get_labeled_alerts()
    print(f"Labeled alerts found: {len(alerts)}")

    if dry_run:
        for a in alerts[:10]:
            print(f"  {a['id'][:30]} gt={a['ground_truth']} ip={a['ip']}")
        if len(alerts) > 10:
            print(f"  ... and {len(alerts) - 10} more")
        conn = _get_connection()
        try:
            existing = conn.execute(
                "SELECT * FROM soc_decisions WHERE alert_id IN"
                " (SELECT id FROM alert_queue WHERE ground_truth IS NOT NULL)"
                " ORDER BY ts ASC"
            ).fetchall()
            existing = [dict(r) for r in existing]
        finally:
            conn.close()
        # Deduplicate: latest decision per alert
        latest: dict[str, dict] = {}
        for d in existing:
            aid = d["alert_id"]
            if aid not in latest or (d.get("ts") or 0) > (latest[aid].get("ts") or 0):
                latest[aid] = d
        decisions = list(latest.values())
        if decisions:
            print(f"\nExisting unique decisions: {len(decisions)}")
            kpis = compute_kpis(decisions, alerts)
            print(json.dumps(kpis, indent=2))
        else:
            print("\nNo existing decisions — run without --dry-run to triage.")
        return {}

    if reset:
        n = reset_labeled_alerts()
        print(f"Reset {n} labeled alerts (cleared stale decisions + failures).")

    from analyzer.soc_agent import _make_llm, triage_alert_by_id

    # Build one shared LLM client, avoids recreating the httpx connection pool
    # per alert, which multiplied the rate-limit pressure on Groq.
    client = _make_llm()
    print(f"LLM client: {client.provider}/{client.model}")

    pending = get_unprocessed_labeled()
    print(f"Unprocessed labeled alerts: {len(pending)}")
    if not pending:
        print("Nothing to triage. Use --reset to retriage all labeled alerts.")
        return {}

    decisions: list[dict] = []
    total = len(pending)
    batch_idx = 0

    for i, alert in enumerate(pending, 1):
        aid = alert["id"]
        gt = alert["ground_truth"]
        try:
            result = await triage_alert_by_id(aid, llm_client=client)
            if result and hasattr(result, "to_db_dict"):
                d = result.to_db_dict()
                d["alert_id"] = aid
                decisions.append(d)
                print(
                    f"  [{i}/{total}] {aid[:25]} gt={gt:10s} -> {result.status:16s} "
                    f"conf={result.confidence:.2f} ms={result.elapsed_ms}"
                )
            else:
                print(f"  [{i}/{total}] {aid[:25]} gt={gt:10s} -> NO RESULT")
        except Exception as exc:
            print(f"  [{i}/{total}] {aid[:25]} gt={gt:10s} -> ERROR: {exc}")

        # Spread: pause between batches to respect LLM rate limits.
        if batch_size > 0 and i % batch_size == 0 and i < total:
            batch_idx += 1
            print(f"  --- batch {batch_idx} done, waiting {spread_seconds:.0f}s (rate-limit spread) ---")
            await asyncio.sleep(spread_seconds)

    try:
        await client.close()
    except Exception:
        pass

    # Reload all alerts + fresh decisions for KPI computation (the triage wrote
    # decisions to the DB via insert_soc_decision inside triage_alert).
    conn = _get_connection()
    try:
        all_alerts = [dict(r) for r in conn.execute(
            "SELECT * FROM alert_queue WHERE ground_truth IS NOT NULL ORDER BY ts_created"
        ).fetchall()]
        all_decisions_raw = [dict(r) for r in conn.execute(
            "SELECT * FROM soc_decisions WHERE alert_id IN"
            " (SELECT id FROM alert_queue WHERE ground_truth IS NOT NULL)"
            " ORDER BY ts ASC"
        ).fetchall()]
    finally:
        conn.close()
    # Deduplicate: latest per alert
    latest_dec: dict[str, dict] = {}
    for d in all_decisions_raw:
        aid = d["alert_id"]
        if aid not in latest_dec or (d.get("ts") or 0) > (latest_dec[aid].get("ts") or 0):
            latest_dec[aid] = d
    all_decisions = list(latest_dec.values())

    kpis = compute_kpis(all_decisions, all_alerts)
    print()
    print("=== PBQ2 KPIs ===")
    print(json.dumps(kpis, indent=2))

    out_path = _ROOT / "data" / "pbq2_kpi_report.json"
    out_path.write_text(json.dumps(kpis, indent=2))
    print(f"\nReport saved to {out_path}")
    return kpis


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dry-run", action="store_true", help="Compute KPIs from existing decisions without new triage.")
    parser.add_argument("--reset", action="store_true", help="Clear stale decisions and re-mark all labeled alerts as unprocessed before triage.")
    parser.add_argument("--batch-size", type=int, default=5, help="Alerts per batch (default: 5). Spread is applied between batches.")
    parser.add_argument("--spread", type=float, default=20.0, help="Seconds to wait between batches (default: 20).")
    args = parser.parse_args()
    asyncio.run(triage_labeled_alerts(
        dry_run=args.dry_run,
        batch_size=args.batch_size,
        spread_seconds=args.spread,
        reset=args.reset,
    ))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
