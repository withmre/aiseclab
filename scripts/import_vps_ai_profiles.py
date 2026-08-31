#!/usr/bin/env python3
"""Import real AI profiles from a VPS export into the local calibration DB.

The local development database rarely holds enough AI sessions to reach the
minimum sample count required by score_calibration (15 per class). The VPS,
in contrast, accumulates thousands of real attacker profiles in
``external_ai_profiles``. This script imports a representative sample of
those profiles so calibration can run locally.

The expected input is a JSON array produced on the VPS:

    # On the VPS:
    .venv/bin/python -c "
    import sqlite3, json
    c = sqlite3.connect('data/defensestack.db')
    c.row_factory = sqlite3.Row
    rows = c.execute('''
        SELECT source, features_json FROM external_ai_profiles
        WHERE source NOT IN ('human_seed','human_real')
          AND features_json IS NOT NULL
          AND features_json != '{}'
          AND length(features_json) > 100
        ORDER BY RANDOM() LIMIT 30
    ''').fetchall()
    out = []
    for r in rows:
        f = json.loads(r['features_json'])
        f['_source'] = r['source']
        out.append(f)
    with open('/tmp/ai_profiles_export.json', 'w') as fh:
        json.dump(out, fh)
    "
    scp <user>@<vps>:/tmp/ai_profiles_export.json /tmp/ai_profiles_export.json

Usage:
    python scripts/import_vps_ai_profiles.py                          # default path
    python scripts/import_vps_ai_profiles.py --input /tmp/other.json  # custom path
    python scripts/import_vps_ai_profiles.py --dry-run                # preview only
"""
from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

# Resolve a sensible default: /tmp on POSIX, %TEMP% on Windows.
if os.name == "nt":
    _DEFAULT_INPUT = Path(os.environ.get("TEMP", ".")) / "ai_profiles_export.json"
else:
    _DEFAULT_INPUT = Path("/tmp/ai_profiles_export.json")


def _get_connection() -> sqlite3.Connection:
    # Ensure project root is importable when run as a plain script.
    _root = Path(__file__).resolve().parent.parent
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))
    try:
        from defensestack.database import _get_connection

        return _get_connection()
    except Exception:
        from project_paths import DATA_DIR

        return sqlite3.connect(DATA_DIR / "defensestack.db")


def _ensure_table(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS external_ai_profiles (
            ip TEXT PRIMARY KEY,
            source TEXT,
            ai_score INTEGER,
            confidence REAL,
            n_samples INTEGER,
            ml_prob REAL,
            features_json TEXT,
            top_signals TEXT,
            first_seen TEXT,
            last_seen TEXT,
            computed_at TEXT
        )
        """
    )
    conn.commit()


def import_profiles(input_path: Path, dry_run: bool = False) -> int:
    if not input_path.exists():
        print(f"[error] Input file not found: {input_path}", file=sys.stderr)
        return 1

    with input_path.open("r", encoding="utf-8") as fh:
        profiles = json.load(fh)

    if not isinstance(profiles, list) or not profiles:
        print(f"[error] Expected a non-empty JSON array in {input_path}", file=sys.stderr)
        return 1

    now = datetime.now(timezone.utc).isoformat()
    inserted = 0

    if dry_run:
        for i, feat in enumerate(profiles):
            src = feat.get("_source", "vps_ai")
            print(f"[dry-run] {i + 1:3d}  source={src}  keys={len(feat)}")
        print(f"[dry-run] Would insert {len(profiles)} AI profiles")
        return 0

    conn = _get_connection()
    _ensure_table(conn)

    for i, feat in enumerate(profiles):
        src = feat.get("_source", "vps_ai")
        feat.pop("_source", None)
        # Use a dedicated IP range (RFC 5737) suffixed by index to avoid clashes.
        ip = f"198.51.100.{i + 1}"
        features_json = json.dumps(feat)
        n_samples = int(feat.get("n_samples", 1))
        ai_score = int(feat.get("ai_score", feat.get("score", 70)))

        conn.execute(
            """
            INSERT INTO external_ai_profiles
                (ip, source, ai_score, confidence, n_samples, ml_prob,
                 features_json, top_signals, first_seen, last_seen, computed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                source=excluded.source,
                ai_score=excluded.ai_score,
                n_samples=excluded.n_samples,
                features_json=excluded.features_json,
                computed_at=excluded.computed_at
            """,
            (
                ip,
                "vps_ai",
                ai_score,
                1.0,
                n_samples,
                None,
                features_json,
                json.dumps(src),
                now,
                now,
                now,
            ),
        )
        inserted += 1

    conn.commit()
    conn.close()
    print(f"[import] Inserted {inserted} AI profiles (source='vps_ai')")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--input",
        type=Path,
        default=_DEFAULT_INPUT,
        help=f"Path to the JSON export (default: {_DEFAULT_INPUT})",
    )
    parser.add_argument("--dry-run", action="store_true", help="Preview without writing")
    args = parser.parse_args()

    return import_profiles(args.input, dry_run=args.dry_run)


if __name__ == "__main__":
    raise SystemExit(main())
