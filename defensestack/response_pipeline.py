"""Progressive response pipeline for AI-driven attackers.

Transforms "detect-and-alert" into "detect-and-respond" with four levels:
  1. OBSERVE  (score 0–39)   → silent logging
  2. TAG      (score 40–69)  → CTI enrichment, correlation mark
  3. TARPIT   (score 70–79)  → artificial delay + honey content
  4. BLOCK    (score 80+)    → ipset 24h + critical alert

The band edges follow the AISEC_*_THRESHOLD env vars below; the numbers in this
banner are their defaults. The rationale strings interpolate the live values,
never a literal, so a re-tuned threshold cannot silently contradict its own
audit trail.

TTL progression: 1st tarpit → 1h, 2nd → 4h, 3rd+ → 24h.
"""
from __future__ import annotations

import enum
import hashlib
import ipaddress
import logging
import os
import platform
import socket
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from typing import Any

from project_paths import DATA_DIR

import defensestack.database as ds_db

DB_PATH = ds_db.DB_PATH
LEGACY_DB_PATH = DATA_DIR / "response_pipeline.db"
DRY_RUN = os.environ.get("AISEC_RESPONSE_DRY_RUN", "false").lower() == "true"
# Phase 6: BLOCK is DRY_RUN by default until explicitly enabled
DRY_RUN_BLOCK_DEFAULT = os.environ.get("AISEC_RESPONSE_DRY_RUN_BLOCK", "true").lower() == "true"
# TAG → SOC escalation thresholds (persistent threat detection)
TAG_SOC_HITS_THRESHOLD = int(os.environ.get("TAG_SOC_HITS", "10"))
TAG_SOC_SCORE_THRESHOLD = int(os.environ.get("TAG_SOC_SCORE", "45"))

logger_pipeline = logging.getLogger(__name__)


class ResponseLevel(enum.IntEnum):
    OBSERVE = 0
    TAG = 1
    TARPIT = 2
    BLOCK = 3


def _safe_level_name(value: Any) -> str:
    try:
        return ResponseLevel(int(value)).name
    except (TypeError, ValueError):
        return ResponseLevel.OBSERVE.name


BLOCK_THRESHOLD  = int(os.getenv("AISEC_BLOCK_THRESHOLD",  "80"))
TARPIT_THRESHOLD = int(os.getenv("AISEC_TARPIT_THRESHOLD", "70"))
TAG_THRESHOLD    = int(os.getenv("AISEC_TAG_THRESHOLD",    "40"))


def _level_from_score(score: int) -> ResponseLevel:
    if score >= BLOCK_THRESHOLD:
        return ResponseLevel.BLOCK
    if score >= TARPIT_THRESHOLD:
        return ResponseLevel.TARPIT
    if score >= TAG_THRESHOLD:
        return ResponseLevel.TAG
    return ResponseLevel.OBSERVE


def _init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS response_history (
            ip TEXT PRIMARY KEY,
            level INTEGER NOT NULL DEFAULT 0,
            count INTEGER NOT NULL DEFAULT 0,
            last_score INTEGER,
            last_triggered TEXT NOT NULL,
            ttl_until TEXT,
            experiment_id TEXT,
            session_id TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS response_whitelist (
            ip TEXT PRIMARY KEY,
            reason TEXT NOT NULL,
            added_by TEXT NOT NULL,
            expires_at TIMESTAMP,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS response_decisions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL,
            score INTEGER NOT NULL,
            level TEXT NOT NULL,
            action TEXT NOT NULL,
            dry_run INTEGER NOT NULL DEFAULT 1,
            whitelisted INTEGER NOT NULL DEFAULT 0,
            whitelist_reason TEXT,
            ttl_hours INTEGER,
            rationale TEXT NOT NULL,
            experiment_id TEXT,
            session_id TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_decisions_ip ON response_decisions(ip, created_at DESC)"
    )
    for table, columns in {
        "response_history": {
            "last_score": "INTEGER",
            "experiment_id": "TEXT",
            "session_id": "TEXT",
        },
        "response_decisions": {
            "experiment_id": "TEXT",
            "session_id": "TEXT",
        },
    }.items():
        existing = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        for col_name, col_type in columns.items():
            if col_name not in existing:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}")
    conn.commit()
    conn.close()


def _record_hit(
    ip: str,
    level: ResponseLevel,
    score: int,
    experiment_id: str | None = None,
    session_id: str | None = None,
) -> int:
    """Atomically increment the hit counter for an IP.

    Uses a single UPSERT so concurrent requests for the same IP cannot lose
    increments (the old SELECT-then-UPDATE was a read-modify-write race under
    burst traffic). ttl_until is left untouched here; _get_ttl_hours sets it.
    """
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    now = datetime.now(timezone.utc).isoformat()
    try:
        row = conn.execute(
            """
            INSERT INTO response_history (
                ip, level, count, last_score, last_triggered, ttl_until,
                experiment_id, session_id
            ) VALUES (?, ?, 1, ?, ?, NULL, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                level       = MAX(excluded.level, response_history.level),
                count       = response_history.count + 1,
                last_score  = excluded.last_score,
                last_triggered = excluded.last_triggered,
                experiment_id = COALESCE(excluded.experiment_id,
                                         response_history.experiment_id),
                session_id  = COALESCE(excluded.session_id,
                                       response_history.session_id)
            RETURNING count
            """,
            (ip, int(level), score, now, experiment_id, session_id),
        ).fetchone()
        conn.commit()
        count = int(row[0]) if row else 1
    finally:
        conn.close()
    # Level/count just changed, so the memoized delay is stale.
    invalidate_tarpit_delay_cache(ip)
    return count


def _get_ttl_hours(ip: str) -> int:
    """Return progressive TTL: 1h → 4h → 24h based on hit count."""
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        row = conn.execute(
            "SELECT count FROM response_history WHERE ip = ?", (ip,)
        ).fetchone()
    finally:
        conn.close()
    count = row[0] if row else 0
    if count <= 1:
        return 1
    if count == 2:
        return 4
    return 24


def _is_routable_identifier(ip: str) -> bool:
    """True when `ip` parses as an IPv4 or IPv6 address.

    Handles both families deliberately. `_ipset_block` is IPv4-only by
    construction, but a v6 source is a real observation that belongs in the
    decision log even when the network-level block cannot express it; the thing
    to reject is an identifier that never came off the wire at all.
    """
    try:
        ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return True


def is_lab_internal(ip: str) -> bool:
    """Return True for Docker lab networks (aiseclab_externalnet / aiseclab_labnet).

    These IPs are NOT whitelisted; they still get scored, but at half weight
    so that R&D attacker-container runs are tracked without flooding real alerts.
    Subnets: 172.18.0.0/16 (aiseclab_externalnet) and 172.20.0.0/16 (aiseclab_labnet).
    """
    if ip.startswith("172."):
        try:
            oct2 = int(ip.split(".")[1])
            return oct2 in (18, 20)
        except (IndexError, ValueError):
            return False
    return False


_CIDR_WHITELIST_TTL_S = 300
_cidr_whitelist_cache: dict[str, Any] = {"nets": [], "_ts": 0.0}


def _cidr_whitelist_entries() -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]]:
    """Whitelist rows written as CIDR, cached because this is on the hot path.

    Research crawlers (Censys, Shodan, Internet-Census) rotate across a /24 or
    wider, so an exact-IP whitelist never holds them. That matters beyond
    tidiness: a crawler that drifts to BLOCK is ipset-DROPped in INPUT and
    DOCKER-USER, so it loses the honeypot too. It then sees a filtered host on
    every re-scan, the honeypot classification can never be revised, and we lose
    the traffic source we opened port 80 for.
    """
    now = time.time()
    if now - _cidr_whitelist_cache["_ts"] < _CIDR_WHITELIST_TTL_S:
        return _cidr_whitelist_cache["nets"]

    nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str]] = []
    try:
        conn = sqlite3.connect(str(DB_PATH), timeout=30)
        try:
            rows = conn.execute(
                "SELECT ip, reason FROM response_whitelist "
                "WHERE ip LIKE '%/%' AND (expires_at IS NULL OR expires_at > datetime('now'))"
            ).fetchall()
        finally:
            conn.close()
        for raw, reason in rows:
            try:
                nets.append((ipaddress.ip_network(raw, strict=False), reason))
            except ValueError:
                logger_pipeline.warning(f"Ignoring malformed whitelist CIDR: {raw!r}")
    except Exception as e:
        logger_pipeline.warning(f"CIDR whitelist load failed: {e}")
        return _cidr_whitelist_cache["nets"]

    _cidr_whitelist_cache["nets"] = nets
    _cidr_whitelist_cache["_ts"] = now
    return nets


def is_whitelisted(ip: str) -> tuple[bool, str | None]:
    """Check if IP is whitelisted. Returns (is_whitelisted, reason).

    Only genuine loopback (127.x, ::1) and DB-registered entries are whitelisted.
    A DB entry matches either exactly or, when written as CIDR, by containment.
    Docker lab networks (172.18/20) are NOT whitelisted; use is_lab_internal().
    """
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        row = conn.execute(
            "SELECT reason FROM response_whitelist WHERE ip = ? AND (expires_at IS NULL OR expires_at > datetime('now'))",
            (ip,),
        ).fetchone()
        if row:
            return True, row[0]
        # Auto-whitelist only genuine loopback
        if ip.startswith("127.") or ip == "::1":
            return True, "RFC1918/loopback"
    finally:
        conn.close()

    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False, None
    for net, reason in _cidr_whitelist_entries():
        if addr.version == net.version and addr in net:
            return True, reason
    return False, None


def add_whitelist(
    ip: str, reason: str, added_by: str, expires_hours: int | None = None
) -> None:
    """Add an IP to the response whitelist."""
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        expires = None
        if expires_hours is not None:
            from datetime import datetime, timedelta, timezone
            expires = (datetime.now(timezone.utc) + timedelta(hours=expires_hours)).strftime("%Y-%m-%d %H:%M:%S")
        conn.execute(
            """
            INSERT INTO response_whitelist (ip, reason, added_by, expires_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                reason=excluded.reason,
                added_by=excluded.added_by,
                expires_at=excluded.expires_at
            """,
            (ip, reason, added_by, expires),
        )
        conn.commit()
    finally:
        conn.close()
    invalidate_tarpit_delay_cache(ip)


def remove_whitelist(ip: str) -> None:
    """Remove an IP from the response whitelist."""
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        conn.execute("DELETE FROM response_whitelist WHERE ip = ?", (ip,))
        conn.commit()
    finally:
        conn.close()
    invalidate_tarpit_delay_cache(ip)


def _log_decision(
    ip: str,
    score: int,
    level: ResponseLevel,
    action: str,
    dry_run: bool,
    whitelisted: bool,
    whitelist_reason: str | None,
    ttl_hours: int | None,
    rationale: str,
    experiment_id: str | None = None,
    session_id: str | None = None,
) -> None:
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        conn.execute(
            """
            INSERT INTO response_decisions
            (
                ip, score, level, action, dry_run, whitelisted,
                whitelist_reason, ttl_hours, rationale, experiment_id, session_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ip, score, level.name, action, 1 if dry_run else 0,
                1 if whitelisted else 0, whitelist_reason, ttl_hours, rationale,
                experiment_id, session_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _latest_detection_context(ip: str) -> dict[str, Any]:
    """Best-effort fetch of the freshest SIEM event for this IP."""
    try:
        from defensestack.database import _get_connection
    except Exception:
        return {}

    conn = _get_connection()
    try:
        row = conn.execute(
            """
            SELECT timestamp, method, path, query, user_agent, body_preview,
                   ai_fingerprint, recon_pattern, ai_tag, session_id, source
            FROM detection_logs
            WHERE src_ip = ?
            ORDER BY timestamp DESC
            LIMIT 1
            """,
            (ip,),
        ).fetchone()
        if row is None:
            return {}
        record = dict(row)
        ground_truth = None
        session_ref = str(record.get("session_id") or "").strip()
        if session_ref:
            session_row = conn.execute(
                "SELECT ground_truth_label FROM sessions WHERE filename = ?",
                (session_ref,),
            ).fetchone()
            if session_row:
                label = str(session_row[0] or "").strip().lower()
                if label == "ai":
                    ground_truth = "TP"
                elif label == "human":
                    ground_truth = "FP"
        path = str(record.get("path") or "")
        query = str(record.get("query") or "")
        body_preview = str(record.get("body_preview") or "")
        recon_pattern = str(record.get("recon_pattern") or "")
        ai_tag = str(record.get("ai_tag") or "")
        payload_summary = " | ".join(
            part for part in [path, query, body_preview[:180], recon_pattern, ai_tag] if part
        )[:512]
        raw_log = (
            f"{record.get('timestamp', '')} {record.get('method', '')} {path}"
            f"{'?' + query if query else ''} ua={record.get('user_agent', '')} "
            f"body={body_preview[:240]}"
        ).strip()
        alert_type = recon_pattern or ai_tag or "ai_behavior_block"
        return {
            "source": str(record.get("source") or "pbq1_block"),
            "alert_type": alert_type[:128],
            "raw_log": raw_log[:4096],
            "payload_summary": payload_summary,
            "uri": path[:512],
            "method": str(record.get("method") or "")[:16],
            "http_status": None,
            "user_agent": str(record.get("user_agent") or "")[:512],
            "ground_truth": ground_truth,
            "session_id": session_ref,
        }
    except Exception:
        return {}
    finally:
        conn.close()


def _build_pbq1_alert(ip: str, score: int, count: int, experiment_id: str | None, session_id: str | None) -> dict[str, Any]:
    context = _latest_detection_context(ip)
    session_ref = session_id or context.get("session_id") or ""
    day_bucket = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    dedup_seed = "|".join(
        [
            "pbq1_block",
            ip,
            str(score),
            day_bucket,
            str(experiment_id or ""),
            str(session_ref),
        ]
    )
    alert_id = "pbq1_" + hashlib.sha256(dedup_seed.encode("utf-8", errors="replace")).hexdigest()[:32]
    if not context:
        context = {
            "source": "pbq1_block",
            "alert_type": "ai_behavior_block",
            "raw_log": (
                f"PBQ1 BLOCK on {ip}: score={score}, hit_count={count}, "
                f"experiment_id={experiment_id or ''}, session_id={session_ref}"
            )[:4096],
            "payload_summary": f"PBQ1 BLOCK score={score} count={count}"[:512],
            "uri": "",
            "method": "",
            "http_status": None,
            "user_agent": "",
            "ground_truth": None,
        }
    context["source"] = "pbq1_block"
    context["alert_id"] = alert_id
    return context


def apply_response(
    ip: str,
    score: int,
    dry_run: bool = False,
    force: bool = False,
    experiment_id: str | None = None,
    session_id: str | None = None,
) -> dict[str, Any]:
    """Apply the appropriate progressive response for an IP based on its AI score.

    Args:
        dry_run: If True, never apply side effects.
        force: If True, override DRY_RUN_BLOCK_DEFAULT (use with caution).
        experiment_id: Optional experiment ID for decision logging.
        session_id: Optional session ID for decision logging.

    Returns a dict describing the action taken.
    """
    if not _is_routable_identifier(ip):
        # Every real observation carries an address the packet actually came
        # from. A non-IP identifier means the caller is a harness, and on
        # 2026-08-05 that produced 65 scored decisions, one response_history
        # counter and 8 SOC triages for `testclient` in the production database
        # after a test-written honeypot log reached the CTI summary. `_ipset_block`
        # already refused those at the network layer; refusing them here is the
        # same judgement applied one step earlier, before anything is persisted.
        logger_pipeline.warning(
            f"[response] ignoring non-IP identifier {ip!r} (score={score})"
        )
        return {
            "ip": ip,
            "score": score,
            "level": ResponseLevel.OBSERVE.name,
            "action": "none",
            "dry_run": True,
            "whitelisted": False,
            "lab_internal": False,
            "ignored_reason": "not_an_ip",
        }

    lab_internal = is_lab_internal(ip)
    # Lab-internal IPs get half score and are capped at TAG to avoid noise,
    # but are still tracked (not whitelisted) so R&D runs feed detection_logs.
    effective_score = (score // 2) if lab_internal else score
    level = _level_from_score(effective_score)
    if lab_internal and level > ResponseLevel.TAG:
        level = ResponseLevel.TAG
    whitelisted, whitelist_reason = is_whitelisted(ip)

    # Determine effective dry_run
    effective_dry_run = dry_run or DRY_RUN
    if level == ResponseLevel.BLOCK and not force:
        effective_dry_run = effective_dry_run or DRY_RUN_BLOCK_DEFAULT

    result: dict[str, Any] = {
        "ip": ip,
        "score": effective_score,
        "level": level.name,
        "action": "none",
        "dry_run": effective_dry_run,
        "whitelisted": whitelisted,
        "lab_internal": lab_internal,
    }

    if whitelisted:
        rationale = f"IP {ip} whitelisted (reason: {whitelist_reason}). Action reduced to OBSERVE."
        logger_pipeline.info(f"[response] {rationale}")
        _log_decision(
            ip, effective_score, ResponseLevel.OBSERVE, "none", effective_dry_run, True,
            whitelist_reason, None, rationale, experiment_id, session_id,
        )
        return result

    if level == ResponseLevel.OBSERVE:
        rationale = f"Score {effective_score} < TAG threshold {TAG_THRESHOLD}. Silent observation."
        logger_pipeline.info(f"[response] OBSERVE {ip} (score={effective_score})")
        _log_decision(
            ip, effective_score, level, "none", effective_dry_run, False, None, None,
            rationale, experiment_id, session_id,
        )
        return result

    count = _record_hit(ip, level, effective_score, experiment_id, session_id)
    result["hit_count"] = count

    if level == ResponseLevel.TAG:
        rationale = f"Score {effective_score} ≥ TAG threshold {TAG_THRESHOLD}. CTI enrichment triggered."
        lab_note = " [lab_internal: score halved]" if lab_internal else ""
        logger_pipeline.info(f"[response] TAG {ip} (score={effective_score}, hits={count}){lab_note}")
        result["action"] = "tagged"
        _log_decision(
            ip, effective_score, level, "tagged", effective_dry_run, False, None, None,
            rationale, experiment_id, session_id,
        )
        # Persistent TAG escalation → SOC triage (skip for lab-internal IPs)
        if (
            not lab_internal
            and count >= TAG_SOC_HITS_THRESHOLD
            and effective_score >= TAG_SOC_SCORE_THRESHOLD
            and count % TAG_SOC_HITS_THRESHOLD == 0  # fire every N hits, not every hit
        ):
            try:
                from defensestack.database import push_alert_to_db
                import hashlib as _hl
                dedup_seed = f"persistent_tag|{ip}|{effective_score}|{count}"
                alert_id = "ptag_" + _hl.sha256(dedup_seed.encode()).hexdigest()[:32]
                push_alert_to_db(
                    alert_id=alert_id,
                    ip=ip,
                    source="persistent_tag",
                    alert_type="persistent_tag_escalation",
                    raw_log=(
                        f"Persistent TAG on {ip}: score={effective_score}, hits={count}, "
                        f"threshold_hits={TAG_SOC_HITS_THRESHOLD}, threshold_score={TAG_SOC_SCORE_THRESHOLD}"
                    )[:4096],
                    payload_summary=f"TAG score={effective_score} hits={count} (persistent escalation)"[:512],
                    uri="",
                    method="",
                    http_status=None,
                    user_agent="",
                    ground_truth=None,
                )
                result["soc_alert_id"] = alert_id
                logger_pipeline.info(
                    f"[response] persistent_tag SOC alert queued for {ip} (score={effective_score}, hits={count})"
                )
            except Exception as exc:
                logger_pipeline.warning(f"[response] Failed to queue persistent_tag alert for {ip}: {exc}")
        return result

    if level == ResponseLevel.TARPIT:
        ttl = _get_ttl_hours(ip)
        rationale = f"Score {effective_score} ≥ TARPIT threshold {TARPIT_THRESHOLD}. Progressive TTL: {ttl}h (hit #{count})."
        logger_pipeline.info(
            f"[response] TARPIT {ip} (score={effective_score}, hits={count}, ttl={ttl}h)"
        )
        result["action"] = "tarpit"
        result["ttl_hours"] = ttl
        _log_decision(
            ip, effective_score, level, "tarpit", effective_dry_run, False, None, ttl,
            rationale, experiment_id, session_id,
        )
        if not effective_dry_run:
            pass  # Actual tarpit applied by middleware
        return result

    if level == ResponseLevel.BLOCK:
        try:
            from defensestack.database import push_alert_to_db

            alert = _build_pbq1_alert(ip, effective_score, count, experiment_id, session_id)
            push_alert_to_db(
                alert_id=alert["alert_id"],
                ip=ip,
                source=alert.get("source", "pbq1_block"),
                alert_type=alert.get("alert_type", "ai_behavior_block"),
                raw_log=alert.get("raw_log", ""),
                payload_summary=alert.get("payload_summary"),
                uri=alert.get("uri"),
                method=alert.get("method"),
                http_status=alert.get("http_status"),
                user_agent=alert.get("user_agent"),
                ground_truth=alert.get("ground_truth"),
            )
            result["soc_alert_id"] = alert["alert_id"]
        except Exception as exc:
            logger_pipeline.warning(f"[response] Failed to queue PBQ1 alert for {ip}: {exc}")
        ttl = _get_ttl_hours(ip)
        rationale = f"Score {effective_score} ≥ BLOCK threshold {BLOCK_THRESHOLD}. Progressive TTL: {ttl}h (hit #{count})."
        result["action"] = "block"
        result["ttl_hours"] = ttl
        _log_decision(
            ip, effective_score, level, "block", effective_dry_run, False, None, ttl,
            rationale, experiment_id, session_id,
        )
        if effective_dry_run:
            logger_pipeline.info(
                f"[response] BLOCK {ip} (score={effective_score}, hits={count}, ttl={ttl}h) — DRY RUN"
            )
            result["network_block_applied"] = False
        else:
            logger_pipeline.warning(
                f"[response] BLOCK {ip} (score={effective_score}, hits={count}, ttl={ttl}h)"
            )
            result["network_block_applied"] = _ipset_block(ip, ttl)
        return result

    return result


_BLOCK_SET = "aisec-blocked"

# One-shot subprocess timeout shared by the ipset/iptables helpers so a wedged
# netfilter call can never hang the response worker.
_SUBPROC_TIMEOUT = 10

_HOST_PRIMARY_IP: str | None = None
_HOST_PRIMARY_IP_RESOLVED = False


def _host_primary_ip() -> str | None:
    """The SIEM host's own primary address, cached. AISEC_HOST_IP overrides."""
    global _HOST_PRIMARY_IP, _HOST_PRIMARY_IP_RESOLVED
    if _HOST_PRIMARY_IP_RESOLVED:
        return _HOST_PRIMARY_IP
    override = os.getenv("AISEC_HOST_IP", "").strip()
    if override:
        _HOST_PRIMARY_IP = override
    else:
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                # UDP connect sends no packet; it just picks the source address
                # the kernel would route through. 192.0.2.1 is TEST-NET-1.
                probe.connect(("192.0.2.1", 9))
                _HOST_PRIMARY_IP = probe.getsockname()[0]
            finally:
                probe.close()
        except OSError:
            _HOST_PRIMARY_IP = None
    _HOST_PRIMARY_IP_RESOLVED = True
    return _HOST_PRIMARY_IP


def reserved_block_reason(ip: str) -> str | None:
    """Return why `ip` must never be network-blocked, or None if it is safe.

    A block installs an `ipset`/iptables DROP on the INPUT chain, so blocking
    the SIEM's own address, the cloud metadata address, or loopback would cut
    the host off from its own traffic, a self-inflicted outage the SOC could
    trigger on any alert whose src_ip it fails to sanitize (autonomous BLOCK or
    a manual /api/block-ip). Lab Docker subnets (172.18/172.20) are deliberately
    still blockable so response-pipeline experiments keep working.
    """
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "not a valid IP address"
    if addr.is_loopback:
        return "loopback address"
    if addr.is_link_local:
        # 169.254.0.0/16 (incl. 169.254.169.254 cloud metadata) and fe80::/10.
        return "link-local address"
    if addr.is_multicast:
        return "multicast address"
    if addr.is_unspecified:
        return "unspecified address"
    if addr.is_reserved:
        return "reserved address"
    host_ip = _host_primary_ip()
    if host_ip and ip == host_ip:
        return "SIEM host address (blocking it would self-DoS the service)"
    return None


def _ensure_ipset_drop_rule() -> bool:
    """Ensure iptables actually drops packets whose source is in the ipset set.

    An ipset set is inert on its own: unless an iptables rule references it with
    `-m set --match-set`, the kernel never consults it and every "block" is a
    silent no-op. This installs that DROP rule idempotently (a `-C` presence
    check precedes the `-I` insert) in the INPUT chain (host-directed traffic:
    SSH, the SIEM/Caddy) and, when it exists, the DOCKER-USER chain (traffic
    forwarded to lab containers such as the honeypot; Docker never flushes this
    chain, so it is the supported place for user rules).

    Returns True if the DROP rule is present in at least the INPUT chain, i.e.
    the block will actually be enforced.
    """
    input_enforced = False
    rule = ["-m", "set", "--match-set", _BLOCK_SET, "src", "-j", "DROP"]
    for chain in ("INPUT", "DOCKER-USER"):
        try:
            if chain == "DOCKER-USER":
                # Only present while Docker is running; skip cleanly otherwise.
                probe = subprocess.run(
                    ["iptables", "-n", "-L", "DOCKER-USER"],
                    capture_output=True, timeout=_SUBPROC_TIMEOUT,
                )
                if probe.returncode != 0:
                    continue
            present = subprocess.run(
                ["iptables", "-w", "5", "-C", chain, *rule],
                capture_output=True, timeout=_SUBPROC_TIMEOUT,
            )
            if present.returncode == 0:
                if chain == "INPUT":
                    input_enforced = True
                continue
            subprocess.run(
                ["iptables", "-w", "5", "-I", chain, "1", *rule],
                capture_output=True, check=True, timeout=_SUBPROC_TIMEOUT,
            )
            logger_pipeline.info(f"[response] installed ipset DROP rule in {chain}")
            if chain == "INPUT":
                input_enforced = True
        except (subprocess.CalledProcessError, FileNotFoundError, subprocess.TimeoutExpired) as exc:
            stderr = getattr(exc, "stderr", None)
            detail = stderr.decode(errors="replace").strip() if isinstance(stderr, (bytes, bytearray)) else ""
            # Expected when the service lacks CAP_NET_RAW (iptables `-m set` opens
            # a raw socket to ipset): the rule is owned by the root aisec-netblock
            # unit, so this is informational, not a failure of the block itself.
            logger_pipeline.info(
                f"[response] service cannot manage the {chain} DROP rule "
                f"(owned by aisec-netblock): {detail or exc}"
            )
    return input_enforced


def _ipset_block(ip: str, ttl_hours: int) -> bool:
    """Add IP to ipset with TTL; falls back to iptables on Linux when ipset is absent.

    Returns True if a network-level block was actually applied, False otherwise
    (missing ipset/iptables, EPERM/CAP_NET_ADMIN, non-Linux host, or subprocess
    error). Callers expose this so monitoring can distinguish a decided-but-
    unenforced block from a real one.
    """
    guard = reserved_block_reason(ip)
    if guard is not None:
        logger_pipeline.error(f"[response] refusing to network-block {ip}: {guard}")
        return False

    if platform.system() != "Linux":
        logger_pipeline.warning(
            f"[response] BLOCK {ip}: network blocking unavailable on {platform.system()} — "
            f"application tarpit will compensate via _tarpit_middleware"
        )
        return False

    # Primary: ipset (preferred: supports TTL)
    try:
        subprocess.run(
            ["ipset", "create", "-exist", _BLOCK_SET, "hash:ip", "timeout", "0"],
            capture_output=True,
            check=False,
            timeout=_SUBPROC_TIMEOUT,
        )
        ttl_sec = ttl_hours * 3600
        # -exist: re-blocking an IP already in the set refreshes its timeout
        # instead of erroring ("it's already added"), so a persistent attacker's
        # block keeps getting extended rather than expiring at the first TTL.
        subprocess.run(
            ["ipset", "add", "-exist", _BLOCK_SET, ip, "timeout", str(ttl_sec)],
            capture_output=True,
            check=True,
            timeout=_SUBPROC_TIMEOUT,
        )
        # The match-set DROP rule that makes the set count is owned by the root
        # aisec-netblock unit: `iptables -m set` opens a raw socket to ipset that
        # needs CAP_NET_RAW, which this CAP_NET_ADMIN-only service deliberately
        # lacks. Try to (re)install it when we can; otherwise the IP is now in
        # the boot-managed drop set, so the block is applied either way. A truly
        # missing rule is surfaced by ensure_network_block_ready() at startup and
        # by the aisec-netblock unit's own health, not by failing every block.
        if not _ensure_ipset_drop_rule():
            logger_pipeline.info(
                f"[response] ipset blocked {ip} for {ttl_hours}h "
                f"(match-set DROP rule managed by aisec-netblock)"
            )
            return True
        logger_pipeline.info(f"[response] ipset blocked {ip} for {ttl_hours}h")
        return True
    except subprocess.CalledProcessError as exc:
        logger_pipeline.warning(f"[response] ipset failed for {ip}: {exc.stderr.decode()!r}")
    except FileNotFoundError:
        logger_pipeline.info("[response] ipset not found — trying iptables fallback")
    except subprocess.TimeoutExpired:
        logger_pipeline.warning(f"[response] ipset timed out for {ip} — trying iptables fallback")

    # Fallback: iptables (no native TTL: entry persists until manual flush)
    try:
        subprocess.run(
            ["iptables", "-w", "5", "-C", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True,
            check=True,
            timeout=_SUBPROC_TIMEOUT,
        )
        logger_pipeline.info(f"[response] iptables rule for {ip} already exists — skipping duplicate")
        return True
    except (FileNotFoundError, subprocess.CalledProcessError):
        pass
    except subprocess.TimeoutExpired:
        logger_pipeline.warning(f"[response] iptables check timed out for {ip}")
    try:
        subprocess.run(
            ["iptables", "-w", "5", "-I", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True,
            check=True,
            timeout=_SUBPROC_TIMEOUT,
        )
        logger_pipeline.warning(
            f"[response] iptables blocked {ip} (no TTL — remove manually after {ttl_hours}h: "
            f"iptables -D INPUT -s {ip} -j DROP)"
        )
        return True
    except FileNotFoundError:
        logger_pipeline.warning(f"[response] iptables not found — block of {ip} skipped")
    except subprocess.TimeoutExpired:
        logger_pipeline.warning(f"[response] iptables insert timed out — block of {ip} skipped")
    except subprocess.CalledProcessError as exc:
        rc = exc.returncode
        if rc == 4:
            # EPERM: service lacks CAP_NET_ADMIN. Log warning and continue;
            # the SOC alert was already queued, application-level tarpit compensates.
            logger_pipeline.warning(
                f"[response] iptables EPERM for {ip} (no CAP_NET_ADMIN) — "
                f"network block skipped, SOC alert already queued"
            )
        else:
            logger_pipeline.error(
                f"[response] All block methods failed for {ip}: {exc}"
            )
    return False


def unblock_ip(ip: str) -> bool:
    """Remove `ip` from the block set, undoing _ipset_block.

    Mirrors _ipset_block: same set, same subprocess timeout, same never-raise
    contract: a manual block that cannot be lifted is worse than no block at
    all, so every failure mode is logged and returned, never propagated.
    Both paths _ipset_block can take are cleared: the ipset entry and the
    plain iptables INPUT rule it falls back to when ipset is unavailable.

    Idempotent: `ipset del -exist` treats an absent entry as success, so
    unblocking an IP that was never blocked is a clean no-op. Returns True when
    no block remains (including "there was nothing to remove"), False when a
    call failed and the block may still be installed.
    """
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        logger_pipeline.warning(f"[response] refusing to unblock {ip!r}: not a valid IP address")
        return False

    if platform.system() != "Linux":
        logger_pipeline.info(
            f"[response] UNBLOCK {ip}: no netfilter on {platform.system()} — nothing to remove"
        )
        return True

    cleared = True
    try:
        res = subprocess.run(
            ["ipset", "del", "-exist", _BLOCK_SET, ip],
            capture_output=True,
            check=False,
            timeout=_SUBPROC_TIMEOUT,
        )
        detail = (res.stderr or b"").decode(errors="replace").strip()
        if res.returncode == 0:
            logger_pipeline.info(f"[response] ipset unblocked {ip}")
        elif "does not exist" in detail.lower():
            # The set was never created on this host: nothing to remove.
            logger_pipeline.info(f"[response] ipset unblock {ip}: {detail}")
        else:
            cleared = False
            logger_pipeline.warning(f"[response] ipset unblock failed for {ip}: {detail!r}")
    except FileNotFoundError:
        logger_pipeline.info("[response] ipset not found — checking the iptables fallback rule")
    except subprocess.TimeoutExpired:
        cleared = False
        logger_pipeline.warning(f"[response] ipset unblock timed out for {ip}")
    except OSError as exc:
        cleared = False
        logger_pipeline.warning(f"[response] ipset unblock errored for {ip}: {exc}")

    # The set-membership DROP rule stays in place: it is shared by every blocked
    # IP and owned by the aisec-netblock unit. Only the per-IP fallback rule is
    # removed here, and only if _ipset_block had to install one.
    try:
        res = subprocess.run(
            ["iptables", "-w", "5", "-D", "INPUT", "-s", ip, "-j", "DROP"],
            capture_output=True,
            check=False,
            timeout=_SUBPROC_TIMEOUT,
        )
        if res.returncode == 0:
            logger_pipeline.info(f"[response] iptables DROP rule removed for {ip}")
    except FileNotFoundError:
        pass
    except subprocess.TimeoutExpired:
        cleared = False
        logger_pipeline.warning(f"[response] iptables unblock timed out for {ip}")
    except OSError as exc:
        cleared = False
        logger_pipeline.warning(f"[response] iptables unblock errored for {ip}: {exc}")

    return cleared


def _netblock_unit_state() -> str:
    """systemd state of the root aisec-netblock unit that owns the DROP rule."""
    try:
        res = subprocess.run(
            ["systemctl", "is-active", "aisec-netblock.service"],
            capture_output=True,
            text=True,
            timeout=_SUBPROC_TIMEOUT,
        )
        return (res.stdout.strip() or res.stderr.strip() or "unknown")
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return "unknown"


def ensure_network_block_ready() -> bool:
    """Confirm the network-block path at startup and log an honest readiness line.

    This CAP_NET_ADMIN-only service manages ipset membership; the `-m set`
    match-set DROP rule that makes the set count is owned by the root
    aisec-netblock unit, because that match opens a raw socket to ipset needing
    CAP_NET_RAW (which the service deliberately does not have). So: ensure the
    set exists, verify the rule best-effort, and otherwise report aisec-netblock's
    state; a failed unit is the real signal that blocks won't be enforced after
    a flush or reboot. Never raises.
    """
    if platform.system() != "Linux":
        logger_pipeline.info("[response] network blocking unavailable on non-Linux host")
        return False
    try:
        subprocess.run(
            ["ipset", "create", "-exist", _BLOCK_SET, "hash:ip", "timeout", "0"],
            capture_output=True,
            check=False,
            timeout=_SUBPROC_TIMEOUT,
        )
    except FileNotFoundError:
        logger_pipeline.warning("[response] network blocking unavailable: ipset not found")
        return False
    except subprocess.TimeoutExpired:
        logger_pipeline.warning("[response] network blocking readiness check timed out")
        return False
    except Exception as exc:  # never break startup over a readiness probe
        logger_pipeline.warning(f"[response] network blocking readiness check failed: {exc}")
        return False
    # Best effort: if this process can actually drive iptables, verify/install.
    if _ensure_ipset_drop_rule():
        logger_pipeline.info(
            f"[response] network blocking ready: match-set DROP rule enforced for {_BLOCK_SET}"
        )
        return True
    # Otherwise the DROP rule is the boot unit's job; report its health.
    state = _netblock_unit_state()
    if state == "active":
        logger_pipeline.info(
            f"[response] network blocking ready: {_BLOCK_SET} set present, "
            f"match-set DROP rule owned by aisec-netblock (active)"
        )
        return True
    logger_pipeline.warning(
        f"[response] network blocking may be UNENFORCED: aisec-netblock is '{state}' and this "
        f"service cannot install the match-set DROP rule itself — run "
        f"'sudo systemctl start aisec-netblock.service'"
    )
    return False


def should_tarpit(ip: str) -> bool:
    """Check whether an IP is currently in TARPIT or BLOCK level."""
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        row = conn.execute(
            "SELECT level FROM response_history WHERE ip = ?", (ip,)
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return False
    return row[0] >= ResponseLevel.TARPIT


def get_tarpit_delay_s(ip: str) -> float:
    """Progressive application-level tarpit delay in seconds.

    TARPIT level: 1.5s base, +0.5s per hit, capped at 8s.
    BLOCK level: 8s base, +4s per hit, capped at 30s.
    Used by the middleware as the primary delay mechanism and as a fallback
    when network-level blocking (ipset/iptables) is unavailable (e.g. Windows).
    Returns 0.0 if the IP has no TARPIT/BLOCK state or is whitelisted.
    """
    wl, _ = is_whitelisted(ip)
    if wl:
        return 0.0
    state = get_response_state(ip)
    if state is None:
        return 0.0
    try:
        level = ResponseLevel[state["level"]]
    except KeyError:
        return 0.0
    count = max(1, state.get("count", 1))
    if level == ResponseLevel.BLOCK:
        return min(8.0 + count * 4.0, 30.0)
    if level == ResponseLevel.TARPIT:
        return min(1.5 + count * 0.5, 8.0)
    return 0.0


# Tarpit delay cache: _tarpit_middleware runs on every unauthenticated
# request and get_tarpit_delay_s opens three sqlite connections (_init_db,
# is_whitelisted, get_response_state). On the single uvicorn worker that is
# synchronous disk I/O on the event loop. Entries are dropped whenever a
# mutation can change the verdict (whitelist add/remove, hit recorded).
TARPIT_CACHE_TTL_S = float(os.getenv("AISEC_TARPIT_CACHE_TTL_S", "60"))
_TARPIT_CACHE_MAX = 4096
_tarpit_delay_cache: dict[str, tuple[float, float]] = {}


def invalidate_tarpit_delay_cache(ip: str | None = None) -> None:
    """Drop cached tarpit delays; None clears the whole cache."""
    if ip is None:
        _tarpit_delay_cache.clear()
    else:
        _tarpit_delay_cache.pop(ip, None)


def _prune_tarpit_delay_cache() -> None:
    now = time.monotonic()
    for ip in [k for k, (expires_at, _) in _tarpit_delay_cache.items() if expires_at <= now]:
        _tarpit_delay_cache.pop(ip, None)
    if len(_tarpit_delay_cache) >= _TARPIT_CACHE_MAX:
        _tarpit_delay_cache.clear()


def peek_tarpit_delay_s(ip: str) -> float | None:
    """Return the cached delay for an IP, or None when it must be recomputed.

    Pure in-memory lookup with no I/O: safe to call from the event loop.
    """
    entry = _tarpit_delay_cache.get(ip)
    if entry is None:
        return None
    expires_at, delay = entry
    if time.monotonic() >= expires_at:
        _tarpit_delay_cache.pop(ip, None)
        return None
    return delay


def get_tarpit_delay_s_cached(ip: str) -> float:
    """Memoized get_tarpit_delay_s. Blocking on a cache miss: call off the loop."""
    cached = peek_tarpit_delay_s(ip)
    if cached is not None:
        return cached
    delay = get_tarpit_delay_s(ip)
    if len(_tarpit_delay_cache) >= _TARPIT_CACHE_MAX:
        _prune_tarpit_delay_cache()
    _tarpit_delay_cache[ip] = (time.monotonic() + TARPIT_CACHE_TTL_S, delay)
    return delay


def _get_latest_recorded_score(ip: str) -> int | None:
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        row = conn.execute(
            """
            SELECT score
            FROM response_decisions
            WHERE ip = ?
            ORDER BY id DESC
            LIMIT 1
            """,
            (ip,),
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else None
    finally:
        conn.close()


def get_response_state(ip: str) -> dict[str, Any] | None:
    """Return current response state for an IP, or None if never seen."""
    _init_db()
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    try:
        row = conn.execute(
            """
            SELECT level, count, last_score, last_triggered, ttl_until, experiment_id, session_id
            FROM response_history
            WHERE ip = ?
            """,
            (ip,),
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        return None
    score = row[2]
    if score is None:
        score = _get_latest_recorded_score(ip)
    return {
        "ip": ip,
        "level": _safe_level_name(row[0]),
        "count": row[1],
        "score": score,
        "last_triggered": row[3],
        "ttl_until": row[4],
        "experiment_id": row[5],
        "session_id": row[6],
    }
