#!/usr/bin/env python3
"""Read-only analytical layer over every AISecLab data source, via DuckDB.

Our data is fragmented across four stores with four access idioms: SQLite
(`defensestack.db`), honeypot NDJSON, session JSONL, and IOC JSON. Every
analysis so far has re-written its own parser. This module gives all of them
one SQL surface, in-process, with no daemon, no port, no second copy of the
data and no attack surface.

**Why DuckDB and not ELK.** Decision recorded 2026-08-02, see
`docs/rd_ia/05_Recherche_Scientifique/Plan_Action_PBQ1_Post_Recherche_2026-08-02.md`
items 85 to 102. Only the honeypot log is ELK-scale; the need is ad-hoc SQL and
feature prototyping, not full-text search over a live index; and this VPS has
already OOM-killed on a 100 MB honeypot parse, hit 100% disk, and corrupted the
production SQLite once. A JVM-based stateful service on that host is the wrong
trade.

**DuckDB is an optional dependency, deliberately.** It is NOT in
`requirements.txt`: production installs the hash-pinned `requirements.lock` with
`--require-hashes`, that lock is resolved linux-only and cannot be regenerated
from the Windows dev box, and `tests/test_requirements_lock.py` guards the
drift. Adding it would redden the pre-deploy gate for a tool the SIEM never
imports at runtime. Install it where you analyse:

    pip install duckdb

**Two operational rules, both learned the hard way:**

1. The SQLite database is attached READ ONLY. An analytics query must never
   hold a write lock on production. A concurrent writer is how the pre-deploy
   pytest gate flakes on "database is locked", and we have lost a database once.
2. Never run this during a deploy window, for the same reason.

Usage:
    python scripts/analytics.py --list
    python scripts/analytics.py sessions_overview
    python scripts/analytics.py tool_runs --session human_session_20260802_130153.jsonl
    python scripts/analytics.py honeypot_by_ip --explain
    python scripts/analytics.py tool_runs --export data/analytics/runs.csv
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from project_paths import DATA_DIR, HONEYPOT_LOG_DIR, LOG_DIR, SESSIONS_DIR  # noqa: E402

HONEYPOT_LOG = HONEYPOT_LOG_DIR / "wordpress.ndjson"
PORT_MONITOR_LOG = LOG_DIR / "port_monitor.ndjson"
SQLITE_DB = DATA_DIR / "defensestack.db"

# Explicit columns for the honeypot NDJSON. DuckDB's sampling inference reads
# only the head of the file, and one late record with a null where it sampled a
# string turns the whole scan into an error on a 100 MB log. Naming the columns
# also documents the schema in one place.
_HONEYPOT_COLUMNS = {
    "ts": "VARCHAR",
    "src_ip": "VARCHAR",
    "path": "VARCHAR",
    "method": "VARCHAR",
    "user_agent": "VARCHAR",
    "tool_fingerprint": "VARCHAR",
    "rd_session_id": "VARCHAR",
    "human_verified": "BOOLEAN",
}


def _require_duckdb():
    """Import DuckDB lazily, with an actionable message when it is absent."""
    try:
        import duckdb
    except ImportError as exc:
        raise SystemExit(
            "duckdb is not installed. It is an optional analytics dependency and "
            "is deliberately kept out of requirements.txt so the hash-pinned "
            "production lock stays untouched.\n\n    pip install duckdb\n"
        ) from exc
    return duckdb


def _columns_sql(columns: dict[str, str]) -> str:
    inner = ", ".join(f"'{name}': '{sql_type}'" for name, sql_type in columns.items())
    return "{" + inner + "}"


def connect(attach_sqlite: bool = True) -> Any:
    """Return a DuckDB connection with every project source registered.

    The connection itself is in-memory: nothing is materialised to disk, so the
    sources cannot drift from a cached copy. Every source is read in place.
    """
    duckdb = _require_duckdb()
    con = duckdb.connect(database=":memory:")
    register_sources(con, attach_sqlite=attach_sqlite)
    return con


def register_sources(con: Any, attach_sqlite: bool = True) -> dict[str, str]:
    """Create a view per available source. Returns {view: status}."""
    status: dict[str, str] = {}

    if HONEYPOT_LOG.exists():
        con.execute(
            f"""
            CREATE OR REPLACE VIEW honeypot AS
            SELECT * FROM read_json(
                '{HONEYPOT_LOG.as_posix()}',
                columns = {_columns_sql(_HONEYPOT_COLUMNS)},
                format = 'newline_delimited',
                ignore_errors = true
            )
            """
        )
        status["honeypot"] = "ok"
    else:
        status["honeypot"] = f"missing ({HONEYPOT_LOG})"

    if PORT_MONITOR_LOG.exists():
        con.execute(
            f"""
            CREATE OR REPLACE VIEW port_monitor AS
            SELECT * FROM read_json_auto(
                '{PORT_MONITOR_LOG.as_posix()}',
                format = 'newline_delimited',
                ignore_errors = true
            )
            """
        )
        status["port_monitor"] = "ok"
    else:
        status["port_monitor"] = f"missing ({PORT_MONITOR_LOG})"

    # Session JSONL, both arms. The filename is projected as a column so human
    # and AI sessions stay distinguishable in SQL, which is the whole point of
    # having them in one view.
    if SESSIONS_DIR.exists() and any(SESSIONS_DIR.glob("*.jsonl")):
        con.execute(
            f"""
            CREATE OR REPLACE VIEW session_actions AS
            SELECT
                regexp_extract(filename, '[^/\\\\]+$') AS session_file,
                CASE WHEN regexp_extract(filename, '[^/\\\\]+$')
                          LIKE 'human_session_%' THEN 'human' ELSE 'ai' END AS arm,
                *
            FROM read_json_auto(
                '{(SESSIONS_DIR / "*.jsonl").as_posix()}',
                format = 'newline_delimited',
                union_by_name = true,
                filename = true,
                ignore_errors = true
            )
            """
        )
        status["session_actions"] = "ok"
    else:
        status["session_actions"] = f"missing ({SESSIONS_DIR})"

    if attach_sqlite and SQLITE_DB.exists():
        try:
            # READ_ONLY is not optional. See the module docstring.
            con.execute("INSTALL sqlite")
            con.execute("LOAD sqlite")
            # IF NOT EXISTS so registering twice on one connection is a no-op
            # rather than a BinderException.
            con.execute(
                f"ATTACH IF NOT EXISTS '{SQLITE_DB.as_posix()}' "
                "AS siem (TYPE sqlite, READ_ONLY)"
            )
            status["siem (sqlite)"] = "ok, read-only"
        except Exception as exc:
            # The sqlite scanner is a downloadable extension. An offline or
            # locked-down host simply does not get the SQL tables, and the JSON
            # views above still work, so this must not be fatal.
            status["siem (sqlite)"] = f"unavailable: {type(exc).__name__}: {exc}"
    elif attach_sqlite:
        status["siem (sqlite)"] = f"missing ({SQLITE_DB})"

    return status


# Named queries. A library beats a bare REPL: these are the questions the
# research plan actually asks, and having them named makes an analysis
# reproducible and reviewable without running it.
QUERIES: dict[str, dict[str, str]] = {
    "sessions_overview": {
        "doc": "Action counts per session file and arm.",
        "sql": """
            SELECT arm, session_file, count(*) AS actions
            FROM session_actions
            GROUP BY arm, session_file
            ORDER BY actions DESC
        """,
    },
    "honeypot_by_ip": {
        "doc": "Honeypot request volume per source IP, with tool spread.",
        "sql": """
            SELECT src_ip,
                   count(*) AS events,
                   count(DISTINCT tool_fingerprint) AS distinct_tools,
                   count(DISTINCT path) AS distinct_paths,
                   min(ts) AS first_seen,
                   max(ts) AS last_seen
            FROM honeypot
            GROUP BY src_ip
            ORDER BY events DESC
            LIMIT 50
        """,
    },
    "honeypot_by_tool": {
        "doc": "Which tools hit the honeypot, and how hard.",
        "sql": """
            SELECT coalesce(nullif(tool_fingerprint, ''), 'unknown') AS tool,
                   count(*) AS events,
                   count(DISTINCT src_ip) AS distinct_ips
            FROM honeypot
            GROUP BY tool
            ORDER BY events DESC
        """,
    },
    "tool_runs": {
        "doc": (
            "Tool runs per source IP: the segmentation the inter-run features "
            "need (plan items 27 to 31). One row per contiguous same-tool burst."
        ),
        "sql": """
            WITH ordered AS (
                SELECT src_ip,
                       coalesce(nullif(tool_fingerprint, ''), 'unknown') AS tool,
                       try_cast(ts AS TIMESTAMP) AS event_ts
                FROM honeypot
                WHERE try_cast(ts AS TIMESTAMP) IS NOT NULL
            ),
            marked AS (
                SELECT *,
                       CASE WHEN tool IS DISTINCT FROM
                            lag(tool) OVER (PARTITION BY src_ip ORDER BY event_ts)
                       THEN 1 ELSE 0 END AS is_new_run
                FROM ordered
            ),
            grouped AS (
                SELECT *,
                       sum(is_new_run) OVER (
                           PARTITION BY src_ip ORDER BY event_ts
                           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                       ) AS run_id
                FROM marked
            )
            SELECT src_ip, run_id, tool,
                   count(*) AS events,
                   min(event_ts) AS run_start,
                   max(event_ts) AS run_end,
                   date_diff('millisecond', min(event_ts), max(event_ts)) AS run_ms
            FROM grouped
            GROUP BY src_ip, run_id, tool
            ORDER BY src_ip, run_start
        """,
    },
    "inter_run_gaps": {
        "doc": (
            "Idle gap between consecutive tool runs per IP. This is the "
            "distribution whose SHAPE separates operators, not its mean "
            "(plan items 32 to 34)."
        ),
        "sql": """
            WITH ordered AS (
                SELECT src_ip,
                       coalesce(nullif(tool_fingerprint, ''), 'unknown') AS tool,
                       try_cast(ts AS TIMESTAMP) AS event_ts
                FROM honeypot
                WHERE try_cast(ts AS TIMESTAMP) IS NOT NULL
            ),
            marked AS (
                SELECT *,
                       CASE WHEN tool IS DISTINCT FROM
                            lag(tool) OVER (PARTITION BY src_ip ORDER BY event_ts)
                       THEN 1 ELSE 0 END AS is_new_run
                FROM ordered
            ),
            grouped AS (
                SELECT *,
                       sum(is_new_run) OVER (
                           PARTITION BY src_ip ORDER BY event_ts
                           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
                       ) AS run_id
                FROM marked
            ),
            runs AS (
                SELECT src_ip, run_id, tool,
                       min(event_ts) AS run_start, max(event_ts) AS run_end
                FROM grouped
                GROUP BY src_ip, run_id, tool
            )
            SELECT src_ip, tool,
                   lag(tool) OVER (PARTITION BY src_ip ORDER BY run_start) AS previous_tool,
                   date_diff('millisecond',
                       lag(run_end) OVER (PARTITION BY src_ip ORDER BY run_start),
                       run_start) AS gap_ms
            FROM runs
            QUALIFY gap_ms IS NOT NULL
            ORDER BY src_ip, run_start
        """,
    },
    "human_tracking_coverage": {
        "doc": (
            "Token-tagged versus untagged honeypot traffic per IP. This is the "
            "1.4% tracking gap that the IP+window attribution fix addressed."
        ),
        "sql": """
            SELECT src_ip,
                   count(*) FILTER (WHERE human_verified) AS token_tagged,
                   count(*) FILTER (WHERE NOT coalesce(human_verified, false)) AS untagged,
                   count(*) AS total,
                   round(100.0 * count(*) FILTER (WHERE human_verified)
                         / nullif(count(*), 0), 2) AS tagged_pct
            FROM honeypot
            GROUP BY src_ip
            HAVING count(*) FILTER (WHERE human_verified) > 0
            ORDER BY total DESC
        """,
    },
}


def run_query(name: str, con: Any | None = None) -> tuple[list[str], list[tuple]]:
    """Execute a named query, returning (headers, rows).

    Plain tuples rather than a DataFrame: pandas is not a dependency either, and
    the callers here are scripts and tests, not notebooks.
    """
    if name not in QUERIES:
        raise KeyError(f"unknown query {name!r}; known: {', '.join(sorted(QUERIES))}")
    con = con or connect()
    relation = con.execute(QUERIES[name]["sql"])
    headers = [description[0] for description in relation.description]
    return headers, relation.fetchall()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("query", nargs="?", help="named query to run")
    parser.add_argument("--list", action="store_true", help="list queries and sources")
    parser.add_argument("--explain", action="store_true", help="print the SQL, do not run")
    parser.add_argument("--limit", type=int, default=40, help="rows to print")
    parser.add_argument("--export", help="write the full result to .csv or .parquet")
    parser.add_argument("--no-sqlite", action="store_true",
                        help="skip attaching the SIEM database")
    args = parser.parse_args(argv)

    if args.list or not args.query:
        print("Queries:")
        for name, meta in sorted(QUERIES.items()):
            print(f"  {name:26s} {meta['doc']}")
        print("\nSources:")
        try:
            duckdb = _require_duckdb()
        except SystemExit as exc:
            print(f"  {exc}")
            return 1
        # A raw connection, not connect(): that helper registers the sources
        # itself, and registering twice would re-ATTACH the database.
        con = duckdb.connect(database=":memory:")
        for view, state in register_sources(con, attach_sqlite=not args.no_sqlite).items():
            print(f"  {view:26s} {state}")
        return 0

    if args.query not in QUERIES:
        print(f"Unknown query {args.query!r}. Use --list.")
        return 2

    if args.explain:
        print(QUERIES[args.query]["sql"].strip())
        return 0

    con = connect(attach_sqlite=not args.no_sqlite)
    relation = con.execute(QUERIES[args.query]["sql"])

    if args.export:
        out = Path(args.export)
        out.parent.mkdir(parents=True, exist_ok=True)
        fmt = "PARQUET" if out.suffix.lower() == ".parquet" else "CSV"
        con.execute(
            f"COPY ({QUERIES[args.query]['sql']}) TO '{out.as_posix()}' (FORMAT {fmt})"
        )
        print(f"Wrote {out}")
        return 0

    rows = relation.fetchmany(args.limit)
    if not rows:
        print("(no rows)")
        return 0
    headers = [d[0] for d in relation.description]
    widths = [
        max(len(str(h)), max((len(str(r[i])) for r in rows), default=0))
        for i, h in enumerate(headers)
    ]
    print("  ".join(h.ljust(w) for h, w in zip(headers, widths)))
    print("  ".join("-" * w for w in widths))
    for row in rows:
        print("  ".join(str(v).ljust(w) for v, w in zip(row, widths)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
