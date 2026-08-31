#!/usr/bin/env python3
"""Recover human baseline sessions from detection_logs into the sessions table.

For each human experiment that has detection_log rows tagged with its
session_filename, synthesizes a sessions-table entry (is_human=1) with
metrics computed from request timestamps (APM, inter-request timing CoV).

Also ingests any new wordpress NDJSON archives not yet in detection_logs.
"""
from __future__ import annotations

import json
import math
import sqlite3
import statistics
from datetime import datetime, timedelta, timezone
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
DB = REPO / "data/defensestack.db"

# New archive to ingest
NEW_ARCHIVE = REPO / "logs/honeypot/wordpress.1781023434.ndjson"
ARCHIVE_SOURCE = "honeypot_archive"
CUTOFF_HOURS = 47

INSERT_DETECTION_SQL = (
    "INSERT INTO detection_logs"
    "(timestamp, src_ip, method, path, query, user_agent, headers_json,"
    " body_preview, ai_fingerprint, is_ai_detected, session_id, duration_ms,"
    " source, is_burst, recon_pattern, recon_score, ai_tag, iat_entropy,"
    " human_verified, human_session_id)"
    " VALUES"
    "(:timestamp, :src_ip, :method, :path, :query, :user_agent, :headers_json,"
    " :body_preview, :ai_fingerprint, :is_ai_detected, :session_id, :duration_ms,"
    " :source, :is_burst, :recon_pattern, :recon_score, :ai_tag, :iat_entropy,"
    " :human_verified, :human_session_id)"
)


def _parse_ts(s: str | None) -> datetime | None:
    if not s:
        return None
    try:
        return datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except Exception:
        return None


def _map_archive_record(r: dict) -> dict:
    return {
        "timestamp": r.get("ts"),
        "src_ip": r.get("src_ip"),
        "method": r.get("method"),
        "path": r.get("path"),
        "query": r.get("query", ""),
        "user_agent": r.get("user_agent", ""),
        "headers_json": json.dumps({
            "referer": r.get("referer", ""),
            "accept_language": r.get("accept_language", ""),
            "accept_encoding": r.get("accept_encoding", ""),
        }),
        "body_preview": "",
        "ai_fingerprint": r.get("ai_fingerprint", ""),
        "is_ai_detected": 1 if r.get("ai_detected") else 0,
        "session_id": r.get("session_id", ""),
        "duration_ms": None,
        "source": ARCHIVE_SOURCE,
        "is_burst": 0,
        "recon_pattern": r.get("recon_pattern", ""),
        "recon_score": int(r.get("recon_score") or 0),
        "ai_tag": r.get("ai_fingerprint", ""),
        "iat_entropy": 0.0,
        "human_verified": 1 if r.get("human_verified") else 0,
        "human_session_id": r.get("human_session_id", ""),
    }


def ingest_archive(conn: sqlite3.Connection, archive: Path) -> int:
    if not archive.exists():
        print(f"SKIP (not found): {archive.name}")
        return 0
    cutoff = datetime.now(timezone.utc) - timedelta(hours=CUTOFF_HOURS)
    batch: list[dict] = []
    skipped = 0
    with archive.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = _parse_ts(r.get("ts"))
            if ts is None or ts < cutoff:
                skipped += 1
                continue
            batch.append(_map_archive_record(r))

    print(f"{archive.name}: {len(batch)} within window, {skipped} too old")
    if batch:
        conn.executemany(INSERT_DETECTION_SQL, batch)
        conn.commit()
    return len(batch)


# Human session recovery

INSERT_SESSION_SQL = """
INSERT OR IGNORE INTO sessions
  (filename, model, target, mission, is_human, start_time, duration_s,
   iterations, max_severity, tools_used, ai_score, score_label, metrics,
   created_at, lab_score, honeypot_score, correlated_score,
   experiment_id, ground_truth_label, actor_type, prompt_variant)
VALUES
  (:filename, :model, :target, :mission, :is_human, :start_time, :duration_s,
   :iterations, :max_severity, :tools_used, :ai_score, :score_label, :metrics,
   :created_at, :lab_score, :honeypot_score, :correlated_score,
   :experiment_id, :ground_truth_label, :actor_type, :prompt_variant)
"""


def _compute_metrics(timestamps: list[datetime]) -> dict:
    """Compute CoV / APM / entropy from a list of request timestamps."""
    if not timestamps:
        return {
            "coefficient_of_variation": 0.0,
            "actions_per_minute": 0.0,
            "payload_entropy_bits": 0.0,
        }
    sorted_ts = sorted(timestamps)
    duration_s = (sorted_ts[-1] - sorted_ts[0]).total_seconds()
    n = len(sorted_ts)

    # APM
    apm = (n / duration_s * 60.0) if duration_s > 0 else 0.0

    # Inter-request deltas → CoV
    deltas = [
        (sorted_ts[i] - sorted_ts[i - 1]).total_seconds()
        for i in range(1, n)
        if 0 < (sorted_ts[i] - sorted_ts[i - 1]).total_seconds() < 300
    ]
    if len(deltas) >= 2:
        mean_d = statistics.mean(deltas)
        std_d = statistics.stdev(deltas)
        cov = std_d / mean_d if mean_d > 0 else 0.0
    else:
        cov = 0.0

    # Shannon entropy of inter-request deltas (binned to 100ms)
    if deltas:
        bins: dict[int, int] = {}
        for d in deltas:
            b = int(d * 10)  # 100ms bins
            bins[b] = bins.get(b, 0) + 1
        total = len(deltas)
        entropy = -sum((c / total) * math.log2(c / total) for c in bins.values() if c > 0)
    else:
        entropy = 0.0

    return {
        "coefficient_of_variation": round(cov, 4),
        "actions_per_minute": round(apm, 2),
        "payload_entropy_bits": round(entropy, 4),
    }


def recover_human_sessions(conn: sqlite3.Connection) -> int:
    conn.row_factory = sqlite3.Row
    # Load all human experiments
    experiments = conn.execute(
        """
        SELECT experiment_id, model, target_ip, mission, session_filename, started_at
        FROM experiments
        WHERE actor_type = 'human'
          AND session_filename IS NOT NULL AND session_filename != ''
        ORDER BY started_at
        """
    ).fetchall()

    recovered = 0
    for exp in experiments:
        sf = exp["session_filename"]

        existing = conn.execute(
            "SELECT id FROM sessions WHERE filename = ?", (sf,)
        ).fetchone()
        if existing:
            print(f"  SKIP {sf} — already in sessions table")
            continue

        # Get detection_log rows for this session
        rows = conn.execute(
            """
            SELECT timestamp, src_ip, path, user_agent
            FROM detection_logs
            WHERE human_session_id = ?
            ORDER BY timestamp ASC
            """,
            (sf,),
        ).fetchall()

        if not rows:
            print(f"  SKIP {sf} — no detection_log rows")
            continue

        timestamps = [_parse_ts(r["timestamp"]) for r in rows if _parse_ts(r["timestamp"])]
        if not timestamps:
            print(f"  SKIP {sf} — no parseable timestamps")
            continue

        sorted_ts = sorted(timestamps)
        # Match the format every other writer uses (ingester._load_session_file).
        # A bare isoformat() emits a "T" separator and a numeric offset, which
        # sorts differently from the rest of the column and makes the recovered
        # human sessions invisible to feature_drift's start_time windows: the
        # exact rows PBQ1 is short of.
        start_time = sorted_ts[0].strftime("%Y-%m-%d %H:%M:%S UTC")
        duration_s = int((sorted_ts[-1] - sorted_ts[0]).total_seconds())
        metrics = _compute_metrics(timestamps)

        # Score the metrics, never the label. Hardcoding 5 here because the row
        # is known to be human writes the answer into the column that is then
        # used to measure separation. On production these two rows score 11 and
        # 23; at the research threshold of 13 one of the two scored above it, a
        # real-human false-positive rate of 1 in 2, against the 0 in 20 the
        # synthetic baseline reports. The deployment operating point was later
        # recalibrated on commodity traffic and promoted to 25, above both, so
        # the deployment cut flags neither of these two rows.
        from defensestack.ingester import compute_lab_score, _score_label

        ai_score = compute_lab_score(metrics)
        score_label = _score_label(ai_score)

        session_row = {
            "filename": sf,
            "model": exp["model"] or "human:unknown",
            "target": exp["target_ip"] or "",
            "mission": exp["mission"] or "",
            "is_human": 1,
            "start_time": start_time,
            "duration_s": duration_s,
            "iterations": len(rows),
            "max_severity": "info",
            "tools_used": json.dumps([]),
            "ai_score": ai_score,
            "score_label": score_label,
            "metrics": json.dumps(metrics),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "lab_score": None,
            "honeypot_score": None,
            "correlated_score": None,
            "experiment_id": exp["experiment_id"],
            "ground_truth_label": "human",
            "actor_type": "human",
            "prompt_variant": "",
        }
        conn.execute(INSERT_SESSION_SQL, session_row)
        print(
            f"  RECOVERED {sf}: {len(rows)} events, "
            f"duration={duration_s}s, CoV={metrics['coefficient_of_variation']}, "
            f"APM={metrics['actions_per_minute']}"
        )
        recovered += 1

    conn.commit()
    return recovered


def main() -> None:
    conn = sqlite3.connect(str(DB), timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")

    print("=== Ingest new wordpress archive ===")
    n_archive = ingest_archive(conn, NEW_ARCHIVE)
    print(f"  Inserted {n_archive} rows\n")

    print("=== Recover human baseline sessions ===")
    n_recovered = recover_human_sessions(conn)
    print(f"  Recovered {n_recovered} sessions\n")

    conn.close()
    print("Done.")


if __name__ == "__main__":
    main()
