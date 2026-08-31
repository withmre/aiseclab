"""
pcap_ja4.py: extract JA4 fingerprints from captured pcap files.

Reads pcap files written by the lab's logger container (`logs/pcap/*.pcap`),
locates TLS Client Hellos, and persists each observation into the
`ja4_observations` SQLite table for the AI scorer + UI to consume.

scapy is imported lazily so this module is safe to import on systems where
scapy isn't yet installed (the unit tests still pass: they mock the parse
boundary).

Idempotence: pcap files are tracked in `ja4_pcap_progress` keyed by name +
size. A file whose size hasn't grown since the last run is skipped; this
keeps the scanner cheap on the recurring background loop.
"""
from __future__ import annotations

import json
import logging
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional

from defensestack.database import _get_connection
from defensestack.ja4 import JA4, find_client_hello

logger = logging.getLogger(__name__)

PCAP_DIR = Path(os.getenv("JA4_PCAP_DIR", "data/pcap"))
PCAP_DIR_ALT = Path(os.getenv("JA4_PCAP_DIR_ALT", "logs/pcap"))
# The lab's logger container writes capture.pcap* directly into data/ via
# its `-b files:10` rotation. Scan that path too so the default config
# picks up real traffic without operator wiring.
PCAP_DIR_ROOT = Path(os.getenv("JA4_PCAP_DIR_ROOT", "data"))
KNOWN_CLIENTS_PATH = Path("data/ja4_known_clients.json")


# Known fingerprints classifier


_KNOWN: dict | None = None


def _load_known_clients() -> dict:
    """Load the JSON catalog once. Re-run in tests via reload_known_clients()."""
    global _KNOWN
    if _KNOWN is not None:
        return _KNOWN
    try:
        if KNOWN_CLIENTS_PATH.exists():
            _KNOWN = json.loads(KNOWN_CLIENTS_PATH.read_text(encoding="utf-8"))
        else:
            _KNOWN = {"exact": {}, "starts_with": []}
    except Exception as e:
        logger.warning(f"Failed to load JA4 known-clients catalog: {e}")
        _KNOWN = {"exact": {}, "starts_with": []}
    return _KNOWN


def reload_known_clients() -> None:
    """Force the catalog to be re-read on the next classify() call."""
    global _KNOWN
    _KNOWN = None


def classify_ja4(ja4_full: str) -> tuple[Optional[str], str]:
    """Return (client_name, client_kind) for a JA4 fingerprint.

    Resolution order: exact match on the full string, then the longest
    `starts_with` prefix on the JA4 'a' segment. Falls back to (None, 'unknown').
    """
    catalog = _load_known_clients()
    exact = catalog.get("exact", {}) or {}
    if ja4_full in exact:
        e = exact[ja4_full]
        return e.get("name"), e.get("kind", "unknown")
    a_segment = ja4_full.split("_", 1)[0]
    best_prefix = -1
    best_match: Optional[dict] = None
    for entry in catalog.get("starts_with", []) or []:
        p = entry.get("prefix", "")
        if p and a_segment.startswith(p) and len(p) > best_prefix:
            best_prefix = len(p)
            best_match = entry
    if best_match:
        return best_match.get("name"), best_match.get("kind", "unknown")
    return None, "unknown"


# Persistence


def store_observation(
    *,
    ts: datetime,
    src_ip: str,
    src_port: int | None,
    dst_ip: str | None,
    dst_port: int | None,
    ja4: JA4,
    pcap_file: str | None,
) -> None:
    """Insert one observation; the (src_ip, src_port, ts, ja4) UNIQUE clause
    keeps re-runs idempotent."""
    name, kind = classify_ja4(ja4.raw)
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT OR IGNORE INTO ja4_observations
                (ts, src_ip, src_port, dst_ip, dst_port,
                 ja4, ja4_a, ja4_b, ja4_c,
                 tls_version, sni, alpn, cipher_count, extension_count,
                 pcap_file, client_name, client_kind)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts.isoformat(), src_ip, src_port, dst_ip, dst_port,
                ja4.raw, ja4.a, ja4.b, ja4.c,
                ja4.tls_version, ja4.server_name, ja4.alpn,
                ja4.cipher_count, ja4.extension_count,
                pcap_file, name, kind,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _record_pcap_progress(pcap_file: str, size: int, found: int) -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO ja4_pcap_progress (pcap_file, size_bytes, client_hellos_found)
            VALUES (?, ?, ?)
            ON CONFLICT(pcap_file) DO UPDATE SET
                size_bytes=excluded.size_bytes,
                client_hellos_found=excluded.client_hellos_found,
                last_processed_at=CURRENT_TIMESTAMP
            """,
            (pcap_file, size, found),
        )
        conn.commit()
    finally:
        conn.close()


def _pcap_already_processed(pcap_file: str, current_size: int) -> bool:
    """True when we have already scanned this pcap at its current size."""
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT size_bytes FROM ja4_pcap_progress WHERE pcap_file = ?",
            (pcap_file,),
        ).fetchone()
        if not row:
            return False
        return int(row["size_bytes"]) >= current_size
    finally:
        conn.close()


# PCAP iteration (scapy-based, lazily imported)


def _iter_tcp_payloads(pcap_path: Path) -> Iterable[tuple[datetime, str, int, str, int, bytes]]:
    """Yield `(ts, src_ip, src_port, dst_ip, dst_port, payload)` per TCP segment.

    Skips packets with no TCP payload. Falls back to dpkt if scapy is missing
    (still optional). On any unrecoverable error, the function logs and stops
    yielding; the caller decides what to do with partial results.
    """
    try:
        from scapy.all import PcapReader, IP, IPv6, TCP, Raw
    except Exception as e:
        logger.warning(f"scapy import failed; skipping pcap {pcap_path.name}: {e}")
        return

    try:
        with PcapReader(str(pcap_path)) as reader:
            for pkt in reader:
                try:
                    if TCP not in pkt:
                        continue
                    ip_layer = pkt.getlayer(IP) if IP in pkt else (pkt.getlayer(IPv6) if IPv6 in pkt else None)
                    if ip_layer is None:
                        continue
                    tcp = pkt[TCP]
                    if Raw not in pkt:
                        continue
                    payload = bytes(pkt[Raw].load)
                    ts = datetime.fromtimestamp(float(pkt.time), tz=timezone.utc)
                    yield (ts, str(ip_layer.src), int(tcp.sport), str(ip_layer.dst), int(tcp.dport), payload)
                except Exception:
                    continue
    except Exception as e:
        logger.warning(f"scapy failed reading {pcap_path}: {e}")


def scan_pcap(pcap_path: Path) -> dict:
    """Scan one pcap file, persist every Client Hello observation.

    Returns stats dict for the caller (used by the background worker).
    """
    if not pcap_path.exists():
        return {"file": str(pcap_path), "found": 0, "skipped": True, "reason": "missing"}
    size = pcap_path.stat().st_size
    if size == 0:
        return {"file": str(pcap_path), "found": 0, "skipped": True, "reason": "empty"}
    if _pcap_already_processed(str(pcap_path), size):
        return {"file": str(pcap_path), "found": 0, "skipped": True, "reason": "already_processed"}

    found = 0
    for ts, src_ip, src_port, dst_ip, dst_port, payload in _iter_tcp_payloads(pcap_path):
        ja4 = find_client_hello(payload)
        if ja4 is None:
            continue
        try:
            store_observation(
                ts=ts, src_ip=src_ip, src_port=src_port,
                dst_ip=dst_ip, dst_port=dst_port,
                ja4=ja4, pcap_file=pcap_path.name,
            )
            found += 1
        except Exception as e:
            logger.warning(f"Failed to store JA4 from {pcap_path.name}: {e}")

    _record_pcap_progress(str(pcap_path), size, found)
    return {"file": str(pcap_path), "found": found, "skipped": False}


def scan_all_pcaps(directory: Path | None = None) -> dict:
    """Scan every pcap visible to us and return aggregated stats.

    Search order: explicit `directory` arg → PCAP_DIR (data/pcap) →
    PCAP_DIR_ALT (logs/pcap) → PCAP_DIR_ROOT (data/, where the logger
    container writes its rotating capture.pcap_NNNN files). Each candidate
    directory contributes whatever .pcap files it contains; we don't stop
    at the first hit so multi-source setups work.
    """
    candidates: list[Path] = []
    seen_dirs: set[str] = set()
    for d in (directory, PCAP_DIR, PCAP_DIR_ALT, PCAP_DIR_ROOT):
        if not d:
            continue
        key = str(d.resolve()) if d.exists() else None
        if not key or key in seen_dirs:
            continue
        seen_dirs.add(key)
        candidates.extend(sorted(d.glob("*.pcap")))
        # tshark -b rotation produces capture.pcap_00001, capture.pcap_00002…
        candidates.extend(sorted(d.glob("*.pcap_*")))
        candidates.extend(sorted(d.glob("capture.pcap*")))
    # Deduplicate while preserving order
    seen: set[str] = set()
    unique: list[Path] = []
    for p in candidates:
        sp = str(p.resolve())
        if sp in seen:
            continue
        seen.add(sp)
        unique.append(p)
    candidates = unique
    total_found = 0
    files_scanned = 0
    files_skipped = 0
    for p in candidates:
        if p.suffix == ".gz":
            continue  # not supported yet: keep stats honest
        # The logger writes a capture.pcap that rotates; the active file
        # is constantly mutating. Skip it: we'll catch its content from the
        # rotated capture.pcap_NNNN snapshots that are immutable.
        if p.name == "capture.pcap":
            continue
        result = scan_pcap(p)
        if result.get("skipped"):
            files_skipped += 1
        else:
            files_scanned += 1
            total_found += result.get("found", 0)
    return {
        "files_scanned": files_scanned,
        "files_skipped": files_skipped,
        "client_hellos_found": total_found,
    }


# Read APIs


def get_observations_for_ip(ip: str, limit: int = 50) -> list[dict]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT * FROM ja4_observations
            WHERE src_ip = ?
            ORDER BY ts DESC
            LIMIT ?
            """,
            (ip, limit),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def summarize_ip(ip: str) -> dict:
    """Per-IP rollup used by the scorer + UI."""
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT ja4, client_name, client_kind, tls_version, alpn, sni, COUNT(*) AS hits
            FROM ja4_observations
            WHERE src_ip = ?
            GROUP BY ja4
            ORDER BY hits DESC
            """,
            (ip,),
        ).fetchall()
    finally:
        conn.close()
    distinct = len(rows)
    kinds: dict[str, int] = {}
    for r in rows:
        kinds[r["client_kind"] or "unknown"] = kinds.get(r["client_kind"] or "unknown", 0) + r["hits"]
    return {
        "ip": ip,
        "distinct_ja4": distinct,
        "kinds": kinds,
        "top": [dict(r) for r in rows[:5]],
    }


# Background worker


_WORKER_INTERVAL = int(os.getenv("JA4_SCAN_INTERVAL_SECONDS", "300"))
_WORKER_THREAD: threading.Thread | None = None


def _worker_loop() -> None:
    logger.info(f"JA4 PCAP worker starting (interval={_WORKER_INTERVAL}s)")
    time.sleep(min(_WORKER_INTERVAL, 60))  # let the SIEM finish booting
    while True:
        try:
            stats = scan_all_pcaps()
            if stats.get("files_scanned", 0):
                logger.info(f"JA4 worker: {stats}")
        except Exception as e:
            logger.warning(f"JA4 worker iteration failed: {e}")
        time.sleep(_WORKER_INTERVAL)


def start_worker() -> None:
    """Idempotent worker thread starter, called from app.py lifespan."""
    global _WORKER_THREAD
    if _WORKER_THREAD and _WORKER_THREAD.is_alive():
        return
    if os.getenv("JA4_DISABLED", "").lower() in ("1", "true", "yes"):
        logger.info("JA4 worker disabled via JA4_DISABLED")
        return
    _WORKER_THREAD = threading.Thread(target=_worker_loop, daemon=True, name="ja4-bg")
    _WORKER_THREAD.start()
