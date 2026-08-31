#!/usr/bin/env python3
"""Diagnose why the JA4 TLS-fingerprint dimension is empty (PBQ1).

ja4_observations has held 0 rows despite the worker running and pcaps being
tracked. This script reports each stage of the pipeline so the empty dimension
is explained rather than mistaken for "working", and states the infrastructure
change that would populate it.

Root cause (confirmed on production): the logger container captures its own
`eth0`, which is the Docker bridge. Public HTTPS terminates at Caddy on the
host, so by the time honeypot traffic reaches the bridge it is already-decrypted
HTTP; there is no TLS ClientHello on that interface to fingerprint. JA4 needs a
capture point that sees the real client handshake:

  - capture the host's public interface (where client TLS lands), or
  - enable a TLS-fingerprint log at Caddy.

Both are VPS1-side changes. The earlier VPS2 external-attacker flow was
retired: the spare host is honeypot-only and cannot run the attacker.

Read-only. Requires DB access; the ClientHello count is optional and only run
with --scan (it shells out to tshark on the newest pcap).

Usage:
    PYTHONPATH=. python scripts/diagnose_ja4.py
    PYTHONPATH=. python scripts/diagnose_ja4.py --scan   # also count ClientHellos
"""
from __future__ import annotations

import argparse
import glob
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from defensestack.database import DB_PATH  # noqa: E402
from project_paths import PROJECT_ROOT  # noqa: E402


def _count(conn: sqlite3.Connection, table: str) -> int:
    try:
        return conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
    except sqlite3.Error:
        return -1


def _pcap_dirs() -> list[Path]:
    candidates = [
        Path(os.getenv("JA4_PCAP_DIR", "data/pcap")),
        Path(os.getenv("JA4_PCAP_DIR_ALT", "logs/pcap")),
        Path(os.getenv("JA4_PCAP_DIR_ROOT", "data")),
    ]
    return [PROJECT_ROOT / c for c in candidates]


def _newest_pcap() -> Path | None:
    files: list[str] = []
    for d in _pcap_dirs():
        files.extend(glob.glob(str(d / "*.pcap")))
    if not files:
        return None
    return Path(max(files, key=lambda f: os.path.getmtime(f)))


def _clienthello_count(pcap: Path) -> int | None:
    """Count TLS ClientHellos in one pcap via tshark, if tshark is available."""
    try:
        out = subprocess.run(
            ["tshark", "-r", str(pcap), "-Y", "tls.handshake.type == 1",
             "-T", "fields", "-e", "tls.handshake.type"],
            capture_output=True, text=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if out.returncode != 0:
        return None
    return sum(1 for line in out.stdout.splitlines() if line.strip())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--scan", action="store_true", help="count ClientHellos in the newest pcap")
    args = ap.parse_args()

    conn = sqlite3.connect(str(DB_PATH))
    try:
        obs = _count(conn, "ja4_observations")
        prog = _count(conn, "ja4_pcap_progress")
    finally:
        conn.close()

    pcaps = sorted({p for d in _pcap_dirs() for p in glob.glob(str(d / "*.pcap"))})
    print("JA4 pipeline diagnosis")
    print(f"  pcap directories searched : {[str(d) for d in _pcap_dirs()]}")
    print(f"  pcap files found          : {len(pcaps)}")
    print(f"  pcaps tracked in progress  : {prog}")
    print(f"  ja4_observations rows      : {obs}")

    hello = None
    if args.scan:
        newest = _newest_pcap()
        if newest:
            hello = _clienthello_count(newest)
            shown = "tshark unavailable" if hello is None else str(hello)
            print(f"  newest pcap                : {newest.name}")
            print(f"  TLS ClientHellos in it     : {shown}")

    print()
    if obs > 0:
        print("JA4 is populating. Nothing to diagnose.")
    elif not pcaps:
        print("No pcaps at all: the logger container is not writing captures where "
              "the worker looks. Check the logger mount and JA4_PCAP_DIR*.")
    elif hello == 0:
        print("Pcaps exist but contain no TLS ClientHello. Confirmed root cause: the "
              "capture point sees already-decrypted HTTP (Docker bridge, post-Caddy), "
              "not client TLS. Move capture to the host public interface, or add a "
              "Caddy TLS-fingerprint log.")
    elif hello is None:
        # Not scanned (or tshark unavailable): state the known cause rather than
        # implying handshakes are present. Claiming "ClientHellos exist" on the
        # default run contradicts the confirmed production finding.
        print("Pcaps exist but no observations were written, and the ClientHello count "
              "was not measured on this run.")
        print("Known root cause on this deployment: the logger captures the Docker "
              "bridge, where traffic is already-decrypted HTTP (TLS terminates at "
              "Caddy on the host), so there is no ClientHello to fingerprint.")
        print("Re-run with --scan to confirm on this host, then fix by capturing the "
              "host public interface or adding a Caddy TLS-fingerprint log.")
    else:
        print(f"Pcaps contain {hello} TLS ClientHello(s) but no observations were "
              "written: the capture point is fine and the extraction step is failing. "
              "Check the worker log (defensestack.pcap_ja4) for errors.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
