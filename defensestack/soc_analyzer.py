"""
soc_analyzer.py: Enhanced attack analysis for the SOC dashboard.
Aggregates multiple log sources and handles various date formats.
"""

from __future__ import annotations

import json
import logging
import os
import re
import statistics
import threading
import time
import urllib.request
import urllib.error
import glob
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any

from defensestack.cti_engine import (
    note_provider_http_failure,
    provider_request_json,
    provider_circuit_note_failure,
    provider_circuit_note_success,
    provider_circuit_open,
)
from defensestack.external_ai_detector import batch_compute_ai_profiles
from project_paths import honeypot_log_path

logger = logging.getLogger(__name__)

# Log paths. Unset PORT_MONITOR_LOG means the port-monitor enrichment is simply
# unavailable; an empty default would resolve to the cwd, not "off".
_PORT_MONITOR_LOG_ENV = os.getenv("PORT_MONITOR_LOG")
PORT_MONITOR_LOG = Path(_PORT_MONITOR_LOG_ENV) if _PORT_MONITOR_LOG_ENV else None

# Port → service name map (CTI classification)
_PORT_SERVICES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS",
    445: "SMB", 1433: "MSSQL", 1521: "Oracle DB", 2375: "Docker API",
    2376: "Docker TLS", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5672: "RabbitMQ", 5900: "VNC", 6379: "Redis", 8080: "HTTP Proxy",
    8443: "HTTPS Alt", 9042: "Cassandra", 9200: "Elasticsearch",
    11211: "Memcached", 27017: "MongoDB", 50000: "SAP",
}

# VPS reputation cache (in-memory + SQLite persistence)
_reputation_cache: dict = {}
_reputation_cache_ts: float = 0.0
_REPUTATION_TTL = 3600  # seconds

# SOC data TTL cache
_SOC_CACHE: dict = {}
_SOC_CACHE_LOCK = threading.Lock()
_SOC_TTL = 300  # seconds between background refreshes
_SOC_AUTH_SCAN_BYTES = max(256 * 1024, int(os.getenv("SOC_AUTH_SCAN_BYTES", str(8 * 1024 * 1024))))
_SOC_HONEYPOT_SCAN_BYTES = max(256 * 1024, int(os.getenv("SOC_HONEYPOT_SCAN_BYTES", str(12 * 1024 * 1024))))

# Paths to search for logs (aggregates all matches)
AUTH_LOG_GLOBS = [
    "/var/log/auth.log*",
    "/var/log/secure*",
]

# Regex for ISO and Syslog
_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")

_FAIL_RE = re.compile(r"Failed\s+\w+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([\d.]+)")
_ACCEPT_RE = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([\d.]+)")
_INVALID_RE = re.compile(r"Invalid user\s+(\S+)\s+from\s+([\d.]+)")
_SUDO_FAIL_RE = re.compile(r"sudo:\s+(\S+)\s+:\s+auth\s+failure\s+.*?\s+user=(\S+)")
_UFW_BLOCK_RE = re.compile(r"\[UFW\s+BLOCK\].*?SRC=([\d.]+)\s+DST=.*?PROTO=(\S+)\s+DPT=(\d+)")

def _parse_any_ts(line: str) -> datetime | None:
    """Try to extract a timestamp from a log line in various formats."""
    # Try ISO
    m = _ISO_RE.search(line)
    if m:
        try: return datetime.fromisoformat(m.group(1)).replace(tzinfo=timezone.utc)
        except Exception as exc:
            logger.warning("ISO timestamp parse failed: %s", exc)
            return None
    
    # Try Syslog
    m = _SYSLOG_RE.search(line)
    if m:
        try:
            ts = datetime.strptime(m.group(1), "%b %d %H:%M:%S")
            return ts.replace(year=datetime.now().year, tzinfo=timezone.utc)
        except Exception as exc:
            logger.warning("Syslog timestamp parse failed: %s", exc)
            return None

def _iter_tail_lines(path: str | Path, max_bytes: int):
    """Yield the newest complete UTF-8 lines without reading a whole log."""
    try:
        with open(path, "rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            fh.seek(max(0, size - max_bytes))
            if size > max_bytes:
                fh.readline()  # discard a partial first line
            for raw_line in fh:
                yield raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
    except OSError as exc:
        logger.warning("Could not read %s: %s", path, exc)


def _iter_all_logs():
    """Yield a bounded recent tail of the active authentication logs.

    A SOC screen must not rescan months of rotated logs.  The newest plain-text
    files are enough for the 24-hour operational view; compressed rotations are
    intentionally left to offline investigations.
    """
    files = []
    for g in AUTH_LOG_GLOBS:
        files.extend(glob.glob(g))
    files.sort(key=lambda x: os.path.getmtime(str(x)), reverse=True)

    remaining = _SOC_AUTH_SCAN_BYTES
    for path in files:
        if remaining <= 0 or path.endswith(".gz"):
            continue
        try:
            budget = min(remaining, os.path.getsize(path))
        except OSError:
            continue
        yield from _iter_tail_lines(path, budget)
        remaining -= budget


def _read_all_logs() -> list[str]:
    """Backwards-compat wrapper. Prefer _iter_all_logs() for streaming."""
    return list(_iter_all_logs())

def _cov(values: list[float]) -> float:
    if len(values) < 2: return 0.0
    mu = statistics.mean(values)
    return round(statistics.stdev(values) / mu, 3) if mu > 0 else 0.0

def _classify_attack(total: int, unique_users: int, apm: float, cov_val: float) -> str:
    if unique_users > 15: return "credential_stuffing"
    if apm > 20 and cov_val < 0.35: return "automated_brute_force"
    if apm > 5: return "dictionary_attack"
    if unique_users <= 2: return "targeted_attack"
    return "scanner"

def _threat_score(total: int, unique_users: int, apm: float, cov_val: float, is_active: bool) -> int:
    score = 0
    score += min(25, (total // 10) * 3)
    if apm > 60: score += 20
    elif apm > 10: score += 10
    if unique_users > 15: score += 20
    elif unique_users > 5: score += 10
    if cov_val < 0.30: score += 15
    if is_active: score += 15
    return min(score, 100)

def _sanitize_payload(raw: str) -> str:
    """Replace non-printable characters with hex representation for safe JSON/HTML display."""
    if not raw: return ""
    # Strip or replace unicode replacement character from old logs
    raw = raw.replace("\ufffd", "[?]")
    
    import string
    printable = set(string.printable)
    # \t, \n, \r are okay
    safe = []
    for c in raw:
        if c in printable or c in ('\n', '\r', '\t'):
            safe.append(c)
        else:
            safe.append(f"\\x{ord(c):02x}")
    return "".join(safe)

def _get_port_monitor_data() -> dict[str, Any]:
    """Parse port_monitor.ndjson: hit stats, service distribution, scan detection."""
    _empty = {
        "available": False, "total_hits": 0, "unique_ips": 0,
        "unique_ports": 0, "scans_detected": 0,
        "top_services": [], "scans": [], "recent_events": [],
        "hourly": [],
    }
    if PORT_MONITOR_LOG is None or not PORT_MONITOR_LOG.exists():
        return _empty

    now = datetime.now(timezone.utc)
    cutoff_24h = now - timedelta(hours=24)

    events: list[dict] = []
    try:
        with PORT_MONITOR_LOG.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                try:
                    rec = json.loads(line)
                    ts_str = rec.get("ts", "")
                    if not ts_str:
                        continue
                    ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
                    if ts < cutoff_24h:
                        continue
                    events.append({
                        "ts": ts,
                        "src_ip": str(rec.get("src_ip", "")),
                        "src_port": int(rec.get("src_port", 0)),
                        "dst_port": int(rec.get("dst_port", 0)),
                        "service": str(rec.get("service", _PORT_SERVICES.get(int(rec.get("dst_port", 0)), "unknown"))),
                        "data_type": str(rec.get("data_type", "")),
                        "data_text": str(rec.get("data_text", ""))[:128],
                        "data_len": int(rec.get("data_len", 0)),
                    })
                except Exception:
                    continue
    except Exception as e:
        logger.warning(f"Port monitor log read error: {e}")
        return _empty

    if not events:
        return {**_empty, "available": True}

    # Aggregate service hit counts
    service_counts: dict[str, int] = defaultdict(int)
    port_counts: dict[int, int] = defaultdict(int)
    ip_hits: dict[str, list[tuple[datetime, int]]] = defaultdict(list)

    for e in events:
        service_counts[e["service"]] += 1
        port_counts[e["dst_port"]] += 1
        ip_hits[e["src_ip"]].append((e["ts"], e["dst_port"]))

    top_services = sorted(
        [{"service": s, "count": c} for s, c in service_counts.items()],
        key=lambda x: x["count"], reverse=True,
    )[:12]
    max_svc = top_services[0]["count"] if top_services else 1

    # Port scan detection: same IP → ≥ 3 distinct ports within 120 s
    scans: list[dict] = []
    for ip, hits in ip_hits.items():
        hits.sort(key=lambda x: x[0])
        detected = False
        for i, (ts0, _) in enumerate(hits):
            window_ports = {p for ts, p in hits[i:] if (ts - ts0).total_seconds() <= 120}
            if len(window_ports) >= 3:
                services_hit = [_PORT_SERVICES.get(p, str(p)) for p in sorted(window_ports)]
                scans.append({
                    "ip": ip,
                    "port_count": len(window_ports),
                    "ports": sorted(window_ports),
                    "services": services_hit,
                    "first_ts": ts0.strftime("%H:%M:%S"),
                })
                detected = True
                break
        if not detected:
            pass  # already handled
    scans.sort(key=lambda x: x["port_count"], reverse=True)

    # Hourly distribution
    hour_counts: dict[int, int] = defaultdict(int)
    for e in events:
        hour_counts[e["ts"].hour] += 1
    hourly = [{"hour": h, "label": f"{h:02d}h", "count": hour_counts.get(h, 0)} for h in range(24)]
    max_hour = max((b["count"] for b in hourly), default=1) or 1

    # Recent events (latest 100)
    recent = sorted(events, key=lambda x: x["ts"], reverse=True)[:100]
    recent_display = [
        {
            "ts": e["ts"].strftime("%H:%M:%S"),
            "src_ip": e["src_ip"],
            "dst_port": e["dst_port"],
            "service": e["service"],
            "data_type": e["data_type"],
            "data_text": _sanitize_payload(e["data_text"])[:80],
            "data_text_full": _sanitize_payload(e["data_text"]),
            "data_len": e["data_len"],
            "has_payload": e["data_len"] > 0,
            "full_ts": e["ts"].isoformat(),
        }
        for e in recent
    ]

    return {
        "available": True,
        "total_hits": len(events),
        "unique_ips": len(ip_hits),
        "unique_ports": len(port_counts),
        "scans_detected": len(scans),
        "top_services": top_services,
        "max_svc_count": max_svc,
        "scans": scans[:15],
        "recent_events": recent_display,
        "hourly": hourly,
        "max_hour": max_hour,
    }


def _load_vps_rep_sqlite() -> dict | None:
    """Load VPS reputation from SQLite if cached within TTL."""
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        row = conn.execute(
            "SELECT data FROM vps_reputation_cache WHERE id = 1"
            " AND datetime(cached_at) >= datetime('now', '-1 hour')"
        ).fetchone()
        conn.close()
        if row:
            return json.loads(row["data"])
    except Exception:
        pass
    return None


def _save_vps_rep_sqlite(data: dict) -> None:
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        conn.execute(
            "INSERT INTO vps_reputation_cache (id, data, cached_at) VALUES (1, ?, CURRENT_TIMESTAMP)"
            " ON CONFLICT(id) DO UPDATE SET data=excluded.data, cached_at=excluded.cached_at",
            (json.dumps(data),),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"VPS rep SQLite save failed: {e}")


def _fetch_vps_reputation_http() -> dict[str, Any]:
    """Make live HTTP calls to resolve VPS public IP and reputation."""
    result: dict[str, Any] = {
        "available": False,
        "ip": None,
        "country": None,
        "city": None,
        "isp": None,
        "org": None,
        "asn": None,
        "is_hosting": False,
        "is_proxy": False,
        "abuse_score": None,
        "abuse_reports": None,
        "abuse_last_reported": None,
        "abuseipdb_configured": bool(os.getenv("ABUSEIPDB_KEY")),
    }

    for ipify_url in ("https://api.ipify.org", "https://checkip.amazonaws.com"):
        try:
            with urllib.request.urlopen(ipify_url, timeout=5) as r:
                result["ip"] = r.read().decode().strip()
            break
        except Exception:
            continue

    if not result["ip"]:
        logger.warning("VPS reputation: could not resolve public IP")
        return result

    try:
        fields = "status,country,city,isp,org,as,proxy,hosting,query"
        url = f"http://ip-api.com/json/{result['ip']}?fields={fields}"
        req = urllib.request.Request(url, headers={"User-Agent": "AISecLab/1.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read())
        if data.get("status") == "success":
            result["country"] = data.get("country")
            result["city"] = data.get("city")
            result["isp"] = data.get("isp")
            result["org"] = data.get("org")
            result["asn"] = data.get("as")
            result["is_hosting"] = bool(data.get("hosting"))
            result["is_proxy"] = bool(data.get("proxy"))
            result["available"] = True
    except Exception as e:
        logger.warning(f"ip-api.com lookup failed: {e}")

    abuseipdb_key = os.getenv("ABUSEIPDB_KEY", "").strip()
    if abuseipdb_key and not provider_circuit_open("abuseipdb"):
        try:
            url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={result['ip']}&maxAgeInDays=90&verbose"
            abuse_data = provider_request_json(
                "abuseipdb",
                url,
                headers={
                    "Key": abuseipdb_key,
                    "Accept": "application/json",
                    "User-Agent": "AISecLab/1.0",
                },
                timeout=8,
            )["data"]
            provider_circuit_note_success("abuseipdb")
            result["abuse_score"] = abuse_data.get("abuseConfidenceScore")
            result["abuse_reports"] = abuse_data.get("totalReports")
            result["abuse_last_reported"] = str(abuse_data.get("lastReportedAt") or "")[:10]
        except urllib.error.HTTPError as e:
            note_provider_http_failure("abuseipdb", e)
            logger.warning(f"AbuseIPDB HTTP {e.code}: {e.reason}")
        except Exception as e:
            provider_circuit_note_failure("abuseipdb", str(e))
            logger.warning(f"AbuseIPDB check failed: {e}")

    return result


def _get_vps_reputation() -> dict[str, Any]:
    """Check VPS public IP reputation. In-memory + SQLite cache (TTL 1h)."""
    global _reputation_cache, _reputation_cache_ts

    if _reputation_cache and (time.time() - _reputation_cache_ts) < _REPUTATION_TTL:
        return _reputation_cache

    # Survive service restarts: check SQLite before making HTTP calls
    sqlite_cached = _load_vps_rep_sqlite()
    if sqlite_cached:
        _reputation_cache = sqlite_cached
        _reputation_cache_ts = time.time()
        return _reputation_cache

    result = _fetch_vps_reputation_http()
    _reputation_cache = result
    _reputation_cache_ts = time.time()
    _save_vps_rep_sqlite(result)
    return result


def _compute_soc_data() -> dict[str, Any]:
    lines = _iter_all_logs()  # streaming generator (no full file in RAM)
    now = datetime.now(timezone.utc)
    cutoff_24h = now - timedelta(hours=24)
    cutoff_7d = now - timedelta(days=7)

    fail_events = []
    accept_events = []
    sudo_events = []
    firewall_blocks = []

    # Parse and deduplicate
    seen = set()
    for line in lines:
        ts = _parse_any_ts(line)
        if not ts: continue
        if ts < cutoff_24h:
            continue
        
        # Sudo Failures
        m = _SUDO_FAIL_RE.search(line)
        if m:
            sudo_events.append({"ts": ts, "user": m.group(1), "target_user": m.group(2)})
            continue

        # Firewall Blocks
        m = _UFW_BLOCK_RE.search(line)
        if m:
            firewall_blocks.append({"ts": ts, "ip": m.group(1), "proto": m.group(2), "port": m.group(3)})
            continue

        # Check Failures
        m = _FAIL_RE.search(line) or _INVALID_RE.search(line)
        if m:
            evt = {"ts": ts, "user": m.group(1), "ip": m.group(2), "type": "fail"}
            key = f"{ts.isoformat()}-{evt['ip']}-{evt['user']}"
            if key not in seen:
                fail_events.append(evt)
                seen.add(key)
            continue
        
        # Check Accepts
        m = _ACCEPT_RE.search(line)
        if m:
            evt = {"ts": ts, "method": m.group(1), "user": m.group(2), "ip": m.group(3), "type": "accept"}
            key = f"{ts.isoformat()}-{evt['ip']}-{evt['user']}"
            if key not in seen:
                accept_events.append(evt)
                seen.add(key)

    # Profiling per IP
    ip_events = defaultdict(list)
    for e in fail_events: ip_events[e["ip"]].append(e)

    # Batch compute AI behavioral profiles per IP (SSH)
    ai_profiles = batch_compute_ai_profiles(dict(ip_events))

    # Honeypot enrichment + AI scoring
    honeypot_events = []
    hp_ip_events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    hp_path = honeypot_log_path()
    hp_stats = {"total": 0, "logins": 0, "xmlrpc": 0, "unique_pass": set(), "unique_tools": set(), "unique_tech": set(), "top_pass": defaultdict(int), "top_cves": defaultdict(int), "tech_counts": defaultdict(int)}
    
    hp_cutoff = (now - timedelta(hours=24)).isoformat()
    if hp_path.exists():
        for line in _iter_tail_lines(hp_path, _SOC_HONEYPOT_SCAN_BYTES):
            try:
                rec = json.loads(line)
            except Exception as _exc:
                logger.warning("Failed to parse honeypot log line: %s", _exc)
                continue
            if rec.get("honeypot") != "wordpress": continue
                # Drop events older than 24h before they touch RAM-resident dicts.
                # String compare is safe ONLY when both are ISO 8601: guard with try/except
                # so an unexpected timestamp format doesn't break the entire SOC pipeline.
            rec_ts = rec.get("ts", "")
            if isinstance(rec_ts, str) and rec_ts:
                try:
                    if rec_ts < hp_cutoff:
                        continue
                except TypeError:
                    pass

            src_ip = str(rec.get("src_ip", ""))
            if src_ip:
                hp_ip_events[src_ip].append(rec)
                
            hp_stats["total"] += 1
            event = rec.get("event", "")
            if event == "login_attempt":
                hp_stats["logins"] += 1
                if rec.get("password"):
                    hp_stats["unique_pass"].add(rec["password"])
                    hp_stats["top_pass"][rec["password"]] += 1
            elif event == "xmlrpc_probe": hp_stats["xmlrpc"] += 1
                
            # Tool fingerprint
            tool = rec.get("tool_fingerprint") or ""
            if tool and tool not in ("", "browser", "unknown", "empty_ua"):
                hp_stats["unique_tools"].add(str(tool))

            tech = rec.get("technique")
            if tech:
                hp_stats["unique_tech"].add(str(tech))
                hp_stats["tech_counts"][str(tech)] += 1
                
            # Iterate over CVE tags
            cve_tags = rec.get("cve_tags")
            if isinstance(cve_tags, list):
                for cve in cve_tags:
                    if cve: hp_stats["top_cves"][str(cve)] += 1

            if len(honeypot_events) < 30:
                body_raw = str(rec.get("body_raw", ""))
                honeypot_events.append({
                        "ts": str(rec.get("ts", ""))[11:19],
                        "full_ts": str(rec.get("ts", "")),
                        "ip": str(rec.get("src_ip", "?")),
                        "method": str(rec.get("method", "GET")),
                        "path": str(rec.get("path", "/"))[:200],
                        "query": str(rec.get("query", ""))[:200],
                        "ua": str(rec.get("user_agent", ""))[:200],
                        "event": str(event or ""),
                        "technique": str(tech or "generic_probe"),
                        "cves": [str(c) for c in cve_tags][:5] if isinstance(cve_tags, list) else [],
                        "username": str(rec.get("username", ""))[:64],
                        "password": str(rec.get("password", ""))[:64],
                        "tool": str(tool)[:64],
                        "body": body_raw[:256],
                        "body_len": len(body_raw),
                })

    # Batch compute AI behavioral profiles from honeypot data
    hp_ai_profiles: dict[str, dict[str, Any]] = {}
    if hp_ip_events:
        hp_ai_profiles = batch_compute_ai_profiles(dict(hp_ip_events), source="honeypot")

    attackers = []
    for ip, evts in ip_events.items():
        evts.sort(key=lambda x: x["ts"])
        first_ts, last_ts = evts[0]["ts"], evts[-1]["ts"]
        duration_min = max((last_ts - first_ts).total_seconds() / 60.0, 1.0)
        apm = round(len(evts) / duration_min, 2)
        
        deltas = [(evts[i]["ts"] - evts[i-1]["ts"]).total_seconds() * 1000 for i in range(1, len(evts))]
        cov_val = _cov(deltas)
        unique_users = {e["user"] for e in evts}
        is_active = (now - last_ts) < timedelta(minutes=30)
        
        ssh_prof = ai_profiles.get(ip, {})
        hp_prof = hp_ai_profiles.get(ip, {})
        # Merge: pick the profile with the highest AI score; if tie, prefer SSH (more reliable timing)
        ai_prof = ssh_prof
        if hp_prof.get("ai_score", 0) > ssh_prof.get("ai_score", 0):
            ai_prof = hp_prof
        elif hp_prof.get("ai_score", 0) == ssh_prof.get("ai_score", 0) and hp_prof:
            # Merge signals from both when scores are equal
            merged_signals = list(set(ssh_prof.get("top_signals", []) + hp_prof.get("top_signals", [])))
            ai_prof = {**ssh_prof, "top_signals": merged_signals[:5]}
        
        # Trap info from honeypot profile (if any)
        trap_count = hp_prof.get("trap_count", 0)
        trap_types = hp_prof.get("trap_types", [])

        attackers.append({
            "ip": ip,
            "total_attempts": len(evts),
            "unique_usernames": len(unique_users),
            "top_usernames": sorted(list(unique_users))[:8],
            "trap_count": trap_count,
            "trap_types": trap_types,
            "first_seen": first_ts.strftime("%H:%M:%S"),
            "last_seen": last_ts.strftime("%H:%M:%S"),
            "attempts_per_min": apm,
            "cv_inter_attempt": cov_val,
            "attack_type": _classify_attack(len(evts), len(unique_users), apm, cov_val),
            "threat_score": _threat_score(len(evts), len(unique_users), apm, cov_val, is_active),
            "is_active": is_active,
            "ai_score": ai_prof.get("ai_score", 0),
            "ai_confidence": ai_prof.get("confidence", 0.0),
            "ai_signals": ai_prof.get("top_signals", []),
            "ai_label": ai_prof.get("label", "low"),
        })
    attackers.sort(key=lambda x: x["threat_score"], reverse=True)

    # AI leaderboard & distribution
    ai_leaderboard = sorted(
        [a for a in attackers if a["ai_score"] > 0],
        key=lambda x: x["ai_score"],
        reverse=True,
    )[:10]
    ai_high = sum(1 for a in attackers if a["ai_label"] == "high")
    ai_medium = sum(1 for a in attackers if a["ai_label"] == "medium")
    ai_low = sum(1 for a in attackers if a["ai_label"] == "low")
    avg_ai_score = round(sum(a["ai_score"] for a in attackers) / len(attackers), 1) if attackers else 0.0

    # Timeline last 24h
    hour_counts = defaultdict(int)
    for e in fail_events:
        if e["ts"] >= cutoff_24h: hour_counts[e["ts"].hour] += 1
    
    timeline = []
    for h in range(24):
        timeline.append({"hour": h, "label": f"{h:02d}h", "count": hour_counts.get(h, 0)})
    max_hour = max((t["count"] for t in timeline), default=1) or 1

    # Daily trend 7d
    daily_counts = defaultdict(int)
    for e in fail_events:
        if e["ts"] >= cutoff_7d: daily_counts[e["ts"].strftime("%a")] += 1
    daily_trend = [{"day": d, "count": daily_counts.get(d, 0)} for d in ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"]]
    max_daily = max((t["count"] for t in daily_trend), default=1) or 1

    # Accepted logins
    recent_accepts = sorted(accept_events, key=lambda x: x["ts"], reverse=True)[:50]
    accepted_display = [
        {
            "ts": e["ts"].strftime("%H:%M:%S"),
            "user": e["user"],
            "ip": e["ip"],
            "method": e["method"],
            "is_password": e["method"] == "password"
        }
        for e in recent_accepts
    ]

    # Port monitor + VPS reputation
    port_data = _get_port_monitor_data()
    vps_rep = _get_vps_reputation()

    return {
        "log_path": "aggregated",
        "port_monitor": port_data,
        "vps_reputation": vps_rep,
        "stats": {
            "total_attacks": len(fail_events),
            "attacks_last_24h": sum(hour_counts.values()),
            "active_ips_1h": sum(1 for a in attackers if a["is_active"]),
            "accepted_logins": len(accept_events),
            "sudo_failures": len(sudo_events),
            "firewall_blocks": len(firewall_blocks),
            "top_attacker_ip": attackers[0]["ip"] if attackers else "—",
            "top_threat_score": attackers[0]["threat_score"] if attackers else 0,
            "attack_rate_per_hour": round(sum(hour_counts.values())/24, 1),
            "success_rate_pct": round(len(accept_events)/(len(fail_events)+len(accept_events))*100, 1) if (len(fail_events)+len(accept_events)) > 0 else 0,
            "ai_high_count": ai_high,
            "ai_medium_count": ai_medium,
            "ai_low_count": ai_low,
            "avg_ai_score": avg_ai_score,
        },
        "ai_leaderboard": ai_leaderboard,
        "attackers": attackers[:20],
        "accepted_logins": accepted_display,
        "sudo_logs": [{"ts": e["ts"].strftime("%H:%M:%S"), "user": e["user"], "target": e["target_user"]} for e in sudo_events[-10:]],
        "firewall_logs": [{"ts": e["ts"].strftime("%H:%M:%S"), "ip": e["ip"], "port": e["port"]} for e in firewall_blocks[-10:]],
        "timeline": timeline,

        "max_hour_count": max_hour,
        "daily_trend": daily_trend,
        "max_daily": max_daily,
        "honeypot": {
            "total_requests": hp_stats["total"],
            "login_attempts": hp_stats["logins"],
            "xmlrpc_probes": hp_stats["xmlrpc"],
            "unique_passwords": len(hp_stats["unique_pass"]),
            "unique_techniques": len(hp_stats["unique_tech"]),
            "unique_tools": len(hp_stats["unique_tools"]),
            "top_passwords": sorted([{"password": p, "count": c} for p, c in hp_stats["top_pass"].items()], key=lambda x: x["count"], reverse=True)[:10],
            "top_cves": sorted([{"cve": c, "count": n} for c, n in hp_stats["top_cves"].items()], key=lambda x: x["count"], reverse=True)[:10],
            "exploit_techniques": sorted([{"technique": t, "count": c} for t, c in hp_stats["tech_counts"].items()], key=lambda x: x["count"], reverse=True)[:10],
            "recent_events": honeypot_events
        }
    }


# TTL cache + background refresh for SOC data

_SOC_COMPUTING = False


def _empty_soc_data() -> dict[str, Any]:
    return {
        "stats": {}, "attackers": [], "timeline": [], "daily_trend": [],
        "honeypot": {}, "max_hour_count": 0, "max_daily": 0,
        "accepted_logins": [], "sudo_logs": [], "firewall_logs": [],
    }


def _refresh_soc_cache_once() -> None:
    global _SOC_CACHE, _SOC_COMPUTING
    try:
        result = _compute_soc_data()
        with _SOC_CACHE_LOCK:
            _SOC_CACHE = result
        _save_soc_cache_to_db(result)
    except Exception as exc:
        logger.warning("SOC cache refresh failed: %s", exc)
    finally:
        with _SOC_CACHE_LOCK:
            _SOC_COMPUTING = False


def get_soc_data() -> dict[str, Any]:
    """Return SOC data from cache.

    On cold start: loads a DB snapshot if fresh. If no snapshot exists, a
    bounded refresh starts in the background and callers receive a lightweight
    computing marker instead of waiting on log parsing.
    """
    global _SOC_COMPUTING, _SOC_CACHE
    with _SOC_CACHE_LOCK:
        if _SOC_CACHE:
            return _SOC_CACHE

    # Cold start: try DB snapshot first (instant)
    db_cache = _load_soc_cache_from_db()
    if db_cache:
        with _SOC_CACHE_LOCK:
            _SOC_CACHE = db_cache
        return db_cache

    # Really empty: refresh in the background and avoid a request stampede.
    with _SOC_CACHE_LOCK:
        if _SOC_COMPUTING:
            return {**_empty_soc_data(), "computing": True}
        _SOC_COMPUTING = True
    threading.Thread(target=_refresh_soc_cache_once, daemon=True, name="soc-cold-start").start()
    return {**_empty_soc_data(), "computing": True}


def _save_soc_cache_to_db(data: dict[str, Any]) -> None:
    """Persist SOC cache dict to SQLite for instant recovery after restart."""
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        conn.execute(
            """
            INSERT INTO cache_snapshots (cache_name, data_json, cached_at)
            VALUES (?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(cache_name) DO UPDATE SET
                data_json=excluded.data_json,
                cached_at=excluded.cached_at
            """,
            ("soc", json.dumps(data, default=str)),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"SOC cache DB save failed: {e}")


def _load_soc_cache_from_db() -> dict[str, Any] | None:
    """Load last SOC cache snapshot from SQLite if fresh (< 24 hours).

    The TTL is intentionally generous: under OOM-restart loops the background
    refresh thread may not finish a single compute for hours, and serving
    yesterday's snapshot is far better than serving an empty page.
    """
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        row = conn.execute(
            "SELECT data_json FROM cache_snapshots WHERE cache_name = ? AND datetime(cached_at) >= datetime('now', '-24 hours')",
            ("soc",),
        ).fetchone()
        conn.close()
        if row and row["data_json"]:
            return json.loads(row["data_json"])
    except Exception as e:
        logger.warning(f"SOC cache DB load failed: {e}")
    return None


# Attempt to warm cache from DB on module import
_db_soc = _load_soc_cache_from_db()
if _db_soc:
    with _SOC_CACHE_LOCK:
        _SOC_CACHE = _db_soc
    logger.info("SOC cache warmed from DB snapshot")


def _soc_refresh_loop() -> None:
    global _SOC_CACHE
    # Delay first run so startup + ingestion can settle before heavy compute.
    time.sleep(min(_SOC_TTL, 60))
    while True:
        try:
            result = _compute_soc_data()
            with _SOC_CACHE_LOCK:
                _SOC_CACHE = result
        except Exception as e:
            logger.warning(f"SOC background refresh failed: {e}")
        time.sleep(_SOC_TTL)


# Disabled under the test suite (AISEC_DISABLE_BG_REFRESH): the loop hits the
# shared DB on a timer and races the recovery tests that repoint DB_PATH at a
# malformed file. Production leaves the flag unset.
if os.getenv("AISEC_DISABLE_BG_REFRESH") != "1":
    threading.Thread(target=_soc_refresh_loop, daemon=True, name="soc-bg").start()
