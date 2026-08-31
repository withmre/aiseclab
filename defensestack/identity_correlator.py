"""identity_correlator.py: global cross-IP actor correlation.

Where `human_session_tracking` answers "is this ONE tracked session still the
same operator across IP changes?", this module answers the global question:
"across ALL traffic and over time, which distinct source IPs are actually the
same actor?" It fuses browser fingerprint and network signals, not just the IP.

Design:
  1. Incremental ingest (byte/rowid watermark) collapses the honeypot ndjson +
     detection_logs + ja4_observations into one compact row per src_ip in
     `identity_observations` (JSON-encoded signal sets).
  2. A full re-cluster pass runs union-find over that compact table:
       - strong edge  = shared signed session cookie OR shared soft device
         fingerprint (near-unique -> safe transitive merge);
       - weak edge    = shared (ja4 | user_agent | header_order_hash) triplet,
         but ONLY when that triplet is rare (<= K distinct IPs). A JA4 alone is
         a client TYPE shared by thousands, so it is never a merge key on its
         own, and a common triplet is treated as a non-identifying stopword.
     Each connected component is one identity; `cluster_id` is a deterministic
     hash of its sorted member-IP set.
  3. Clusters + members are persisted (full replace, idempotent) with an
     aggregated AI-agent score looked up cheaply from `external_ai_profiles`.

An import-time daemon (`ident-bg`) refreshes every `_IDENT_TTL` seconds, and is
disabled under pytest by `AISEC_DISABLE_BG_REFRESH=1` (set in conftest.py).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from itertools import product
from typing import Any, Iterable

from defensestack.database import _get_connection
from defensestack.human_session_tracking import _parse_ts, _soft_device_fingerprint
from project_paths import HONEYPOT_LOG_DIR

logger = logging.getLogger(__name__)

_HONEYPOT_PATH = HONEYPOT_LOG_DIR / "wordpress.ndjson"

# Refresh cadence for the background daemon (seconds).
_IDENT_TTL = 600
# Cold-start / on-demand window: records older than this are ignored at ingest.
_COLD_START_WINDOW_DAYS = 30
# "Common client" guard: a weak triplet seen on more than this many distinct
# IPs is a non-identifying stopword and never merges anyone.
_COMMON_CLIENT_MAX_IPS = 8
# Cap how much ndjson a single pass reads, to bound memory on a cold start.
_INGEST_MAX_BYTES = 64 * 1024 * 1024
# Cap DB rows pulled per pass from detection_logs / ja4_observations.
_INGEST_MAX_ROWS = 100_000
# Cap the size of each per-IP signal set, to bound JSON growth for noisy IPs.
_SET_CAP = 50
# Skip weak linking for an IP whose ja4/ua/header sets are larger than this
# (too noisy to derive a stable triplet).
_WEAK_SET_MAX = 3


# Small helpers
def _now() -> datetime:
    return datetime.now(timezone.utc)


def _chunks(seq: list[Any], size: int) -> Iterable[list[Any]]:
    for i in range(0, len(seq), size):
        yield seq[i:i + size]


def _load_json_set(raw: Any) -> set[str]:
    if not raw:
        return set()
    try:
        val = json.loads(raw) if isinstance(raw, str) else raw
    except (json.JSONDecodeError, TypeError):
        return set()
    if isinstance(val, list):
        return {str(x) for x in val if str(x)}
    return set()


def _dump_set(values: set[str]) -> str:
    # Deterministic, capped. Sorting keeps the stored JSON stable across passes.
    return json.dumps(sorted(values)[:_SET_CAP])


def _ts_key(value: str | None) -> datetime:
    """Comparable, always-aware datetime for a possibly-naive ISO timestamp.

    Mixing naive and aware datetimes in min()/max() raises TypeError; JA4 rows
    can carry naive stamps while honeypot/SIEM rows are UTC-aware, so coerce.
    """
    parsed = _parse_ts(value) if value else None
    if parsed is None:
        return datetime.min.replace(tzinfo=timezone.utc)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed


def _min_ts(a: str | None, b: str | None) -> str | None:
    cand = [x for x in (a, b) if x]
    if not cand:
        return None
    return min(cand, key=_ts_key)


def _max_ts(a: str | None, b: str | None) -> str | None:
    cand = [x for x in (a, b) if x]
    if not cand:
        return None
    return max(cand, key=_ts_key)


# Union-find (pure, unit-testable)
class _UnionFind:
    def __init__(self) -> None:
        self._parent: dict[str, str] = {}

    def add(self, x: str) -> None:
        self._parent.setdefault(x, x)

    def find(self, x: str) -> str:
        self.add(x)
        root = x
        while self._parent[root] != root:
            root = self._parent[root]
        # Path compression.
        while self._parent[x] != root:
            self._parent[x], x = root, self._parent[x]
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self._parent[ra] = rb

    def groups(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = defaultdict(list)
        for node in self._parent:
            out[self.find(node)].append(node)
        return out


def build_clusters(
    observations: dict[str, dict[str, Any]],
    common_client_max_ips: int = _COMMON_CLIENT_MAX_IPS,
    weak_links: bool = True,
) -> list[dict[str, Any]]:
    """Cluster IPs by shared signals. Pure function over a compact obs map.

    Args:
        observations: {src_ip: {"device_fps": set, "cookies": set, "ja4s": set,
            "uas": set, "header_hashes": set, ...}}. Values may be sets or lists.
        common_client_max_ips: weak-triplet stopword threshold (K).
        weak_links: enable the rare-triplet weak-edge tier.

    Returns:
        List of cluster dicts with keys: member_ips (sorted), reasons (set of
        signal kinds that created an internal edge), and cluster_id.
    """
    uf = _UnionFind()
    for ip in observations:
        uf.add(ip)

    # Inverted indexes value -> set(ip).
    strong_index: dict[tuple[str, str], set[str]] = defaultdict(set)  # (kind, value) -> ips
    weak_index: dict[str, set[str]] = defaultdict(set)               # triplet -> ips

    for ip, obs in observations.items():
        for kind in ("cookies", "device_fps"):
            for value in _as_set(obs.get(kind)):
                strong_index[(kind, value)].add(ip)
        if weak_links:
            ja4s = _as_set(obs.get("ja4s"))
            uas = _as_set(obs.get("uas"))
            headers = _as_set(obs.get("header_hashes"))
            if (1 <= len(ja4s) <= _WEAK_SET_MAX
                    and 1 <= len(uas) <= _WEAK_SET_MAX
                    and 1 <= len(headers) <= _WEAK_SET_MAX):
                for j, u, h in product(sorted(ja4s), sorted(uas), sorted(headers)):
                    weak_index[f"{j}|{u}|{h}"].add(ip)

    reasons_by_root: dict[str, set[str]] = defaultdict(set)

    def _apply(ips: set[str], reason: str) -> None:
        ips_list = sorted(ips)
        first = ips_list[0]
        for other in ips_list[1:]:
            uf.union(first, other)
        reasons_by_root[uf.find(first)].add(reason)

    # Strong edges first.
    for (kind, _value), ips in strong_index.items():
        if len(ips) >= 2:
            _apply(ips, "device_fp" if kind == "device_fps" else "cookie")

    # Weak edges: only rare triplets (guard against common clients).
    if weak_links:
        for _triplet, ips in weak_index.items():
            if 2 <= len(ips) <= common_client_max_ips:
                _apply(ips, "weak_triplet")

    clusters: list[dict[str, Any]] = []
    for root, members in uf.groups().items():
        member_ips = sorted(members)
        # Reasons attached to any root that merged into this component.
        reasons: set[str] = set()
        for m in member_ips:
            reasons |= reasons_by_root.get(m, set())
        reasons |= reasons_by_root.get(root, set())
        clusters.append({
            "cluster_id": _cluster_id(member_ips),
            "member_ips": member_ips,
            "reasons": reasons,
        })
    return clusters


def _as_set(value: Any) -> set[str]:
    if isinstance(value, set):
        return value
    if isinstance(value, (list, tuple)):
        return {str(x) for x in value if str(x)}
    if isinstance(value, str):
        return _load_json_set(value)
    return set()


def _cluster_id(member_ips: list[str]) -> str:
    joined = "|".join(sorted(member_ips))
    return "id_" + hashlib.sha1(joined.encode("utf-8")).hexdigest()[:16]


def _confidence(ip_count: int, reasons: set[str], has_strong_fp: bool) -> str:
    strong = reasons & {"device_fp", "cookie"}
    if ip_count >= 2 and strong:
        return "high"
    if ip_count >= 2 and ("weak_triplet" in reasons):
        return "medium"
    if has_strong_fp:
        return "medium"
    return "low"


# Watermark state
def _load_state() -> dict[str, int]:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT ndjson_offset, last_detection_id, last_ja4_id "
            "FROM identity_build_state WHERE id = 1"
        ).fetchone()
        if row is None:
            return {"ndjson_offset": 0, "last_detection_id": 0, "last_ja4_id": 0}
        return {
            "ndjson_offset": int(row["ndjson_offset"] or 0),
            "last_detection_id": int(row["last_detection_id"] or 0),
            "last_ja4_id": int(row["last_ja4_id"] or 0),
        }
    finally:
        conn.close()


def _save_state(state: dict[str, int], record_count: int) -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO identity_build_state (
                id, ndjson_offset, last_detection_id, last_ja4_id,
                last_run_at, record_count
            ) VALUES (1, ?, ?, ?, CURRENT_TIMESTAMP, ?)
            ON CONFLICT(id) DO UPDATE SET
                ndjson_offset=excluded.ndjson_offset,
                last_detection_id=excluded.last_detection_id,
                last_ja4_id=excluded.last_ja4_id,
                last_run_at=CURRENT_TIMESTAMP,
                record_count=identity_build_state.record_count + excluded.record_count
            """,
            (state["ndjson_offset"], state["last_detection_id"],
             state["last_ja4_id"], record_count),
        )
        conn.commit()
    finally:
        conn.close()


# Ingest
def _blank_acc() -> dict[str, Any]:
    return {
        "device_fps": set(), "cookies": set(), "ja4s": set(),
        "uas": set(), "header_hashes": set(), "sec_ch_platforms": set(),
        "first_seen": None, "last_seen": None,
        "request_count": 0, "telemetry_count": 0, "interaction_count": 0,
        "max_ai_score": 0, "sample_ua": "", "sample_renderer": "",
    }


def _read_ndjson_since(offset: int) -> tuple[list[dict[str, Any]], int]:
    """Read complete ndjson lines appended since `offset`. Never consumes a
    partially written trailing line, and resets on rotation."""
    path = _HONEYPOT_PATH
    if not path.exists():
        return [], offset
    try:
        size = path.stat().st_size
    except OSError:
        return [], offset
    if offset > size:  # file rotated or truncated
        offset = 0
    try:
        with path.open("rb") as fh:
            fh.seek(offset)
            data = fh.read(_INGEST_MAX_BYTES)
    except OSError:
        return [], offset
    last_nl = data.rfind(b"\n")
    if last_nl == -1:
        return [], offset  # no complete line yet
    consumed = data[:last_nl + 1]
    new_offset = offset + len(consumed)
    records: list[dict[str, Any]] = []
    for line in consumed.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return records, new_offset


def _ingest(window_days: int, full: bool) -> int:
    """Pull new records from all sources into `identity_observations`.

    Returns the number of source records ingested this pass.
    """
    state = _load_state()
    if full:
        state = {"ndjson_offset": 0, "last_detection_id": 0, "last_ja4_id": 0}
    cutoff = _now() - timedelta(days=max(1, window_days))
    acc: dict[str, dict[str, Any]] = defaultdict(_blank_acc)
    ingested = 0

    def _touch(ip: str, ts: str | None) -> dict[str, Any]:
        row = acc[ip]
        row["request_count"] += 1
        if ts:
            row["first_seen"] = _min_ts(row["first_seen"], ts)
            row["last_seen"] = _max_ts(row["last_seen"], ts)
        return row

    def _recent(ts: str | None) -> bool:
        if not ts:
            return True
        parsed = _parse_ts(ts)
        if parsed is None:
            return True
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed >= cutoff

    # 1. Honeypot ndjson (device fp + cookie + UA + Sec-CH-UA + timing).
    records, new_offset = _read_ndjson_since(state["ndjson_offset"])
    for rec in records:
        ip = str(rec.get("src_ip") or "").strip()
        ts = str(rec.get("ts") or "").strip() or None
        if not ip or not _recent(ts):
            continue
        ingested += 1
        row = _touch(ip, ts)
        ua = str(rec.get("user_agent") or "").strip()
        if ua:
            _add_capped(row["uas"], ua)
            if not row["sample_ua"]:
                row["sample_ua"] = ua[:256]
        header_hash = str(rec.get("header_order_hash") or "").strip()
        if header_hash:
            _add_capped(row["header_hashes"], header_hash)
        sec_ch = str(rec.get("sec_ch_ua_platform") or "").strip()
        if sec_ch:
            _add_capped(row["sec_ch_platforms"], sec_ch)
        cookie = str(rec.get("session_id") or "").strip()
        if cookie and not cookie.startswith("ip_") and "." in cookie:
            _add_capped(row["cookies"], cookie)
        event = str(rec.get("event") or "")
        if event == "client_telemetry":
            row["telemetry_count"] += 1
            fp = _soft_device_fingerprint(rec)
            if fp:
                _add_capped(row["device_fps"], fp)
            renderer = str(rec.get("fp_webgl_renderer") or "").strip()
            if renderer and not row["sample_renderer"]:
                row["sample_renderer"] = renderer[:200]
        elif event == "interaction_telemetry":
            row["interaction_count"] += (
                int(rec.get("mouse_move_count") or 0)
                + int(rec.get("click_count") or 0)
                + int(rec.get("keydown_count") or 0)
                + int(rec.get("scroll_count") or 0)
            )
    state["ndjson_offset"] = new_offset

    # 2. detection_logs (UA + score + Sec-CH-UA via headers_json).
    conn = _get_connection()
    try:
        det_rows = conn.execute(
            """
            SELECT id, src_ip, user_agent, headers_json, ai_score,
                   recon_score, is_ai_detected, timestamp
            FROM detection_logs
            WHERE id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (state["last_detection_id"], _INGEST_MAX_ROWS),
        ).fetchall()
        for row in det_rows:
            state["last_detection_id"] = max(state["last_detection_id"], int(row["id"]))
            ip = str(row["src_ip"] or "").strip()
            ts = str(row["timestamp"] or "").strip() or None
            if not ip or not _recent(ts):
                continue
            ingested += 1
            acc_row = _touch(ip, ts)
            ua = str(row["user_agent"] or "").strip()
            if ua:
                _add_capped(acc_row["uas"], ua)
                if not acc_row["sample_ua"]:
                    acc_row["sample_ua"] = ua[:256]
            try:
                headers = json.loads(row["headers_json"] or "{}")
            except (json.JSONDecodeError, TypeError):
                headers = {}
            if isinstance(headers, dict):
                sec_ch = str(headers.get("sec-ch-ua-platform")
                             or headers.get("sec_ch_ua_platform") or "").strip()
                if sec_ch:
                    _add_capped(acc_row["sec_ch_platforms"], sec_ch)
            score = _row_score(row)
            if score > acc_row["max_ai_score"]:
                acc_row["max_ai_score"] = score

        # 3. ja4_observations (TLS fingerprint per IP).
        ja4_rows = conn.execute(
            """
            SELECT id, src_ip, ja4, ts
            FROM ja4_observations
            WHERE id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (state["last_ja4_id"], _INGEST_MAX_ROWS),
        ).fetchall()
        for row in ja4_rows:
            state["last_ja4_id"] = max(state["last_ja4_id"], int(row["id"]))
            ip = str(row["src_ip"] or "").strip()
            ts = str(row["ts"] or "").strip() or None
            if not ip or not _recent(ts):
                continue
            ingested += 1
            acc_row = acc[ip]
            ja4 = str(row["ja4"] or "").strip()
            if ja4:
                _add_capped(acc_row["ja4s"], ja4)
            if ts:
                acc_row["first_seen"] = _min_ts(acc_row["first_seen"], ts)
                acc_row["last_seen"] = _max_ts(acc_row["last_seen"], ts)
    finally:
        conn.close()

    if acc:
        _upsert_observations(acc)
    _save_state(state, ingested)
    return ingested


def _add_capped(target: set[str], value: str) -> None:
    if value in target or len(target) < _SET_CAP:
        target.add(value)


def _row_score(row: Any) -> int:
    for key in ("ai_score", "recon_score"):
        try:
            val = row[key]
        except (KeyError, IndexError, TypeError):
            val = None
        if val is not None:
            try:
                return max(0, min(100, int(val)))
            except (TypeError, ValueError):
                continue
    try:
        if int(row["is_ai_detected"] or 0):
            return 100
    except (KeyError, IndexError, TypeError, ValueError):
        pass
    return 0


def _upsert_observations(acc: dict[str, dict[str, Any]]) -> None:
    conn = _get_connection()
    try:
        ips = list(acc.keys())
        existing: dict[str, dict[str, Any]] = {}
        for chunk in _chunks(ips, 400):
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT src_ip, device_fps, cookies, ja4s, uas, header_hashes,
                       sec_ch_platforms, first_seen, last_seen, request_count,
                       telemetry_count, interaction_count, max_ai_score,
                       sample_ua, sample_renderer
                FROM identity_observations WHERE src_ip IN ({placeholders})
                """,
                chunk,
            ).fetchall()
            for row in rows:
                existing[str(row["src_ip"])] = dict(row)

        for ip, d in acc.items():
            ex = existing.get(ip, {})
            merged = {
                "device_fps": _load_json_set(ex.get("device_fps")) | d["device_fps"],
                "cookies": _load_json_set(ex.get("cookies")) | d["cookies"],
                "ja4s": _load_json_set(ex.get("ja4s")) | d["ja4s"],
                "uas": _load_json_set(ex.get("uas")) | d["uas"],
                "header_hashes": _load_json_set(ex.get("header_hashes")) | d["header_hashes"],
                "sec_ch_platforms": _load_json_set(ex.get("sec_ch_platforms")) | d["sec_ch_platforms"],
            }
            first_seen = _min_ts(ex.get("first_seen"), d["first_seen"])
            last_seen = _max_ts(ex.get("last_seen"), d["last_seen"])
            request_count = int(ex.get("request_count") or 0) + d["request_count"]
            telemetry_count = int(ex.get("telemetry_count") or 0) + d["telemetry_count"]
            interaction_count = int(ex.get("interaction_count") or 0) + d["interaction_count"]
            max_ai_score = max(int(ex.get("max_ai_score") or 0), d["max_ai_score"])
            sample_ua = str(ex.get("sample_ua") or "") or d["sample_ua"]
            sample_renderer = str(ex.get("sample_renderer") or "") or d["sample_renderer"]
            conn.execute(
                """
                INSERT INTO identity_observations (
                    src_ip, device_fps, cookies, ja4s, uas, header_hashes,
                    sec_ch_platforms, first_seen, last_seen, request_count,
                    telemetry_count, interaction_count, max_ai_score,
                    sample_ua, sample_renderer, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                ON CONFLICT(src_ip) DO UPDATE SET
                    device_fps=excluded.device_fps,
                    cookies=excluded.cookies,
                    ja4s=excluded.ja4s,
                    uas=excluded.uas,
                    header_hashes=excluded.header_hashes,
                    sec_ch_platforms=excluded.sec_ch_platforms,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    request_count=excluded.request_count,
                    telemetry_count=excluded.telemetry_count,
                    interaction_count=excluded.interaction_count,
                    max_ai_score=excluded.max_ai_score,
                    sample_ua=excluded.sample_ua,
                    sample_renderer=excluded.sample_renderer,
                    updated_at=CURRENT_TIMESTAMP
                """,
                (
                    ip, _dump_set(merged["device_fps"]), _dump_set(merged["cookies"]),
                    _dump_set(merged["ja4s"]), _dump_set(merged["uas"]),
                    _dump_set(merged["header_hashes"]), _dump_set(merged["sec_ch_platforms"]),
                    first_seen, last_seen, request_count, telemetry_count,
                    interaction_count, max_ai_score, sample_ua, sample_renderer,
                ),
            )
        conn.commit()
    finally:
        conn.close()


# Re-cluster + persist
def _load_observations() -> dict[str, dict[str, Any]]:
    conn = _get_connection()
    try:
        rows = conn.execute(
            """
            SELECT src_ip, device_fps, cookies, ja4s, uas, header_hashes,
                   first_seen, last_seen, request_count, max_ai_score,
                   sample_ua, sample_renderer
            FROM identity_observations
            """
        ).fetchall()
    finally:
        conn.close()
    obs: dict[str, dict[str, Any]] = {}
    for row in rows:
        ip = str(row["src_ip"])
        obs[ip] = {
            "device_fps": _load_json_set(row["device_fps"]),
            "cookies": _load_json_set(row["cookies"]),
            "ja4s": _load_json_set(row["ja4s"]),
            "uas": _load_json_set(row["uas"]),
            "header_hashes": _load_json_set(row["header_hashes"]),
            "first_seen": row["first_seen"],
            "last_seen": row["last_seen"],
            "request_count": int(row["request_count"] or 0),
            "max_ai_score": int(row["max_ai_score"] or 0),
            "sample_ua": str(row["sample_ua"] or ""),
            "sample_renderer": str(row["sample_renderer"] or ""),
        }
    return obs


def _ai_profile(ip: str) -> dict[str, Any]:
    """Cheap cache/DB AI-score lookup (no recompute). Best-effort."""
    try:
        from defensestack.external_ai_detector import get_or_compute_ai_profile
        return get_or_compute_ai_profile(ip, source="honeypot", events=None)
    except Exception:  # detector optional; never fail a build over it
        return {}


def _summarize_cluster(cluster: dict[str, Any], obs: dict[str, dict[str, Any]]) -> dict[str, Any]:
    members = cluster["member_ips"]
    reasons: set[str] = set(cluster["reasons"])
    ip_count = len(members)
    request_count = 0
    first_seen = last_seen = None
    cookies: set[str] = set()
    ja4s: set[str] = set()
    uas: set[str] = set()
    has_strong_fp = False
    scores: list[int] = []
    member_rows: list[dict[str, Any]] = []
    sample_ua = ""
    sample_renderer = ""

    for ip in members:
        o = obs.get(ip, {})
        request_count += int(o.get("request_count") or 0)
        first_seen = _min_ts(first_seen, o.get("first_seen"))
        last_seen = _max_ts(last_seen, o.get("last_seen"))
        m_cookies = _as_set(o.get("cookies"))
        m_dev = _as_set(o.get("device_fps"))
        m_ja4 = _as_set(o.get("ja4s"))
        cookies |= m_cookies
        ja4s |= m_ja4
        uas |= _as_set(o.get("uas"))
        if m_cookies or m_dev:
            has_strong_fp = True
        base_score = int(o.get("max_ai_score") or 0)
        prof = _ai_profile(ip) if (ip_count >= 2 or m_dev or m_cookies) else {}
        ip_score = max(base_score, int(prof.get("ai_score") or 0))
        scores.append(ip_score)
        if not sample_ua:
            sample_ua = str(o.get("sample_ua") or "")
        if not sample_renderer:
            sample_renderer = str(o.get("sample_renderer") or "")
        member_rows.append({
            "src_ip": ip,
            "request_count": int(o.get("request_count") or 0),
            "first_seen": o.get("first_seen"),
            "last_seen": o.get("last_seen"),
            "ai_score": ip_score,
            "device_fp_count": len(m_dev),
            "ja4_count": len(m_ja4),
        })

    ai_score = max(scores) if scores else 0
    ai_score_mean = round(sum(scores) / len(scores), 1) if scores else 0.0
    return {
        "cluster_id": cluster["cluster_id"],
        "ip_count": ip_count,
        "session_count": len(cookies),
        "request_count": request_count,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "ai_score": ai_score,
        "ai_score_mean": ai_score_mean,
        "confidence": _confidence(ip_count, reasons, has_strong_fp),
        "spans_multiple_ips": 1 if ip_count >= 2 else 0,
        "link_reasons": sorted(reasons),
        "distinct_ja4_count": len(ja4s),
        "distinct_ua_count": len(uas),
        "sample_renderer": sample_renderer[:200],
        "sample_ua": sample_ua[:256],
        "members": member_rows,
    }


def _is_interesting(summary: dict[str, Any]) -> bool:
    # A lone unidentified IP with no fingerprint and no score is just traffic,
    # not a trackable identity. Keep cross-IP links, fingerprinted or scored IPs.
    return (
        summary["ip_count"] >= 2
        or bool(summary["link_reasons"])
        or summary["session_count"] > 0
        or summary["ai_score"] > 0
        or summary["distinct_ja4_count"] > 0
    )


def _persist_clusters(summaries: list[dict[str, Any]]) -> None:
    conn = _get_connection()
    try:
        conn.execute("DELETE FROM identity_cluster_members")
        conn.execute("DELETE FROM identity_clusters")
        for s in summaries:
            conn.execute(
                """
                INSERT INTO identity_clusters (
                    cluster_id, ip_count, session_count, request_count,
                    first_seen, last_seen, ai_score, ai_score_mean, confidence,
                    spans_multiple_ips, link_reasons, distinct_ja4_count,
                    distinct_ua_count, sample_renderer, sample_ua, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
                """,
                (
                    s["cluster_id"], s["ip_count"], s["session_count"],
                    s["request_count"], s["first_seen"], s["last_seen"],
                    s["ai_score"], s["ai_score_mean"], s["confidence"],
                    s["spans_multiple_ips"], json.dumps(s["link_reasons"]),
                    s["distinct_ja4_count"], s["distinct_ua_count"],
                    s["sample_renderer"], s["sample_ua"],
                ),
            )
            for m in s["members"]:
                conn.execute(
                    """
                    INSERT INTO identity_cluster_members (
                        cluster_id, src_ip, request_count, first_seen, last_seen,
                        ai_score, device_fp_count, ja4_count
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        s["cluster_id"], m["src_ip"], m["request_count"],
                        m["first_seen"], m["last_seen"], m["ai_score"],
                        m["device_fp_count"], m["ja4_count"],
                    ),
                )
        conn.commit()
    finally:
        conn.close()


def _recluster() -> int:
    obs = _load_observations()
    clusters = build_clusters(obs)
    summaries = [_summarize_cluster(c, obs) for c in clusters]
    summaries = [s for s in summaries if _is_interesting(s)]
    _persist_clusters(summaries)
    return len(summaries)


def refresh_identity_clusters(window_days: int = _COLD_START_WINDOW_DAYS,
                              full: bool = False) -> dict[str, Any]:
    """Ingest new records then fully re-cluster. Returns the summary payload."""
    ingested = _ingest(window_days=window_days, full=full)
    persisted = _recluster()
    logger.info("identity refresh: ingested=%d clusters=%d", ingested, persisted)
    return get_identity_summary()


# Read APIs
_ORDER_COLUMNS = {
    "ips": "ip_count DESC, ai_score DESC",
    "score": "ai_score DESC, ip_count DESC",
    "recent": "last_seen DESC",
    "requests": "request_count DESC",
}


def list_identities(limit: int = 100, min_ips: int = 1,
                    order: str = "ips") -> list[dict[str, Any]]:
    order_sql = _ORDER_COLUMNS.get(order, _ORDER_COLUMNS["ips"])
    limit = max(1, min(1000, int(limit)))
    min_ips = max(1, int(min_ips))
    conn = _get_connection()
    try:
        rows = conn.execute(
            f"""
            SELECT * FROM identity_clusters
            WHERE ip_count >= ?
            ORDER BY {order_sql}
            LIMIT ?
            """,
            (min_ips, limit),
        ).fetchall()
        clusters = [dict(r) for r in rows]
        ids = [c["cluster_id"] for c in clusters]
        members: dict[str, list[str]] = defaultdict(list)
        for chunk in _chunks(ids, 400):
            placeholders = ",".join("?" for _ in chunk)
            mrows = conn.execute(
                f"""
                SELECT cluster_id, src_ip FROM identity_cluster_members
                WHERE cluster_id IN ({placeholders})
                ORDER BY request_count DESC
                """,
                chunk,
            ).fetchall()
            for mr in mrows:
                members[str(mr["cluster_id"])].append(str(mr["src_ip"]))
    finally:
        conn.close()
    for c in clusters:
        c["link_reasons"] = _safe_json_list(c.get("link_reasons"))
        c["member_ips"] = members.get(c["cluster_id"], [])[:12]
    return clusters


def get_identity(cluster_id: str) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM identity_clusters WHERE cluster_id = ?",
            (cluster_id,),
        ).fetchone()
        if row is None:
            return None
        cluster = dict(row)
        mrows = conn.execute(
            """
            SELECT src_ip, request_count, first_seen, last_seen, ai_score,
                   device_fp_count, ja4_count
            FROM identity_cluster_members WHERE cluster_id = ?
            ORDER BY request_count DESC
            """,
            (cluster_id,),
        ).fetchall()
    finally:
        conn.close()
    cluster["link_reasons"] = _safe_json_list(cluster.get("link_reasons"))
    cluster["members"] = [dict(m) for m in mrows]
    return cluster


def get_identity_for_ip(ip: str) -> dict[str, Any] | None:
    """Return the correlated identity (cluster) a single IP belongs to, if any.

    Union-find components are disjoint, so an IP maps to at most one persisted
    cluster. Used by the CTI attacker sheet to surface cross-IP correlation.
    """
    ip = str(ip or "").strip()
    if not ip:
        return None
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT cluster_id FROM identity_cluster_members WHERE src_ip = ? LIMIT 1",
            (ip,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    return get_identity(str(row["cluster_id"]))


def get_identity_summary() -> dict[str, Any]:
    conn = _get_connection()
    try:
        total = conn.execute("SELECT COUNT(*) AS c FROM identity_clusters").fetchone()["c"]
        multi = conn.execute(
            "SELECT COUNT(*) AS c FROM identity_clusters WHERE ip_count >= 2"
        ).fetchone()["c"]
        high = conn.execute(
            "SELECT COUNT(*) AS c FROM identity_clusters WHERE confidence = 'high'"
        ).fetchone()["c"]
        tracked = conn.execute(
            "SELECT COUNT(*) AS c FROM identity_observations"
        ).fetchone()["c"]
        scored = conn.execute(
            "SELECT COUNT(*) AS c FROM identity_clusters WHERE ai_score >= 70"
        ).fetchone()["c"]
        state = conn.execute(
            "SELECT last_run_at, record_count FROM identity_build_state WHERE id = 1"
        ).fetchone()
    finally:
        conn.close()
    return {
        "total_identities": int(total or 0),
        "multi_ip_identities": int(multi or 0),
        "high_confidence": int(high or 0),
        "tracked_ips": int(tracked or 0),
        "likely_ai_identities": int(scored or 0),
        "last_build": (state["last_run_at"] if state else None),
        "records_ingested": (int(state["record_count"]) if state and state["record_count"] else 0),
    }


def _safe_json_list(raw: Any) -> list[str]:
    if not raw:
        return []
    try:
        val = json.loads(raw) if isinstance(raw, str) else raw
    except (json.JSONDecodeError, TypeError):
        return []
    return [str(x) for x in val] if isinstance(val, list) else []


# Background daemon (disabled under pytest by AISEC_DISABLE_BG_REFRESH=1)
def _ident_refresh_loop() -> None:
    time.sleep(min(_IDENT_TTL, 60))  # let startup settle, like soc-bg
    while True:
        try:
            refresh_identity_clusters()
        except Exception as exc:  # never let the daemon die
            logger.warning("identity refresh degraded: %s", exc)
        time.sleep(_IDENT_TTL)


if os.getenv("AISEC_DISABLE_BG_REFRESH") != "1":
    threading.Thread(target=_ident_refresh_loop, daemon=True, name="ident-bg").start()
