#!/usr/bin/env python3
"""One-shot: ingest archived wordpress NDJSON files into detection_logs (within 48h window)."""
import json
import sqlite3
import sys
from datetime import datetime, timezone, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import sql_timestamp

REPO = Path(__file__).resolve().parents[1]
DB = REPO / "data/defensestack.db"
ARCHIVES = [
    REPO / "logs/honeypot/wordpress.1780925698.ndjson",
    REPO / "logs/honeypot/wordpress.1780988858.ndjson",
]
CUTOFF = datetime.now(timezone.utc) - timedelta(hours=47)

INSERT_SQL = (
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


def parse_ts(ts_str: str | None) -> datetime | None:
    if not ts_str:
        return None
    try:
        return datetime.fromisoformat(ts_str)
    except Exception:
        return None


def map_record(r: dict) -> dict:
    return {
        # Normalise through the same helper the live ingest path uses. A raw
        # ISO-8601 "T" separator sorts above the space that datetime('now')
        # renders, so an un-normalised row is invisible to every time-window
        # query on this table.
        "timestamp": sql_timestamp(r.get("ts")),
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
        "source": "honeypot_archive",
        "is_burst": 0,
        "recon_pattern": r.get("recon_pattern", ""),
        "recon_score": int(r.get("recon_score") or 0),
        "ai_tag": r.get("ai_fingerprint", ""),
        "iat_entropy": 0.0,
        "human_verified": 1 if r.get("human_verified") else 0,
        "human_session_id": r.get("human_session_id", ""),
    }


def main() -> None:
    conn = sqlite3.connect(str(DB), timeout=15)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=10000")

    total_inserted = 0
    total_skipped = 0

    for archive in ARCHIVES:
        if not archive.exists():
            print(f"SKIP (not found): {archive.name}")
            continue

        batch = []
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
                ts = parse_ts(r.get("ts"))
                if ts is None or ts < CUTOFF:
                    skipped += 1
                    continue
                batch.append(map_record(r))

        print(f"{archive.name}: {len(batch)} within 48h window, {skipped} too old")

        if batch:
            conn.executemany(INSERT_SQL, batch)
            conn.commit()
            total_inserted += len(batch)

        total_skipped += skipped

    conn.close()
    print(f"\nDone. Inserted: {total_inserted} | Skipped (too old): {total_skipped}")


if __name__ == "__main__":
    main()
