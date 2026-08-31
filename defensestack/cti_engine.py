"""
cti_engine.py: Cyber Threat Intelligence engine for DefenseStack.

Enriches, correlates and exports multi-source security data.

Features:
  1. IP enrichment (geolocation, ASN, hosting, proxy, Tor/VPN flags)
  2. Cross-source correlation (auth.log ↔ honeypot ↔ port-monitor ↔ sessions)
  3. MITRE ATT&CK technique mapping
  4. Unified per-IP timeline
  5. Public blocklist/feedlist checks (SANS, Emerging Threats)
  6. STIX 2.1 / MISP / CSV export

Uses SQLite for caching enrichment results (TTL = 24 h) to avoid
hammering external APIs and respect rate limits.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.request
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from project_paths import honeypot_log_path

logger = logging.getLogger(__name__)

# CTI data TTL cache
_CTI_CACHE: dict = {}
_CTI_CACHE_LOCK = threading.Lock()
_CTI_TTL = 120  # seconds between background refreshes

from defensestack.database import _get_connection

# Cache configuration
_ENRICHMENT_TTL_HOURS = 24
_ABUSEIPDB_TTL_HOURS = 24
_SHODAN_TTL_HOURS = 7 * 24  # member quota is 100 credits/month; 7-day TTL keeps refreshes rare

# Per-day / per-month quota safeguards (read once at import; configurable via .env)
try:
    _ABUSEIPDB_DAILY_LIMIT = max(0, int(os.getenv("ABUSEIPDB_DAILY_LIMIT", "900")))
except ValueError:
    _ABUSEIPDB_DAILY_LIMIT = 900
try:
    _SHODAN_DAILY_LIMIT = max(0, int(os.getenv("SHODAN_DAILY_LIMIT", "5")))
except ValueError:
    _SHODAN_DAILY_LIMIT = 5
try:
    _SHODAN_MONTHLY_LIMIT = max(0, int(os.getenv("SHODAN_MONTHLY_LIMIT", "90")))
except ValueError:
    _SHODAN_MONTHLY_LIMIT = 90

_EXTERNAL_FETCH_LOCK = threading.Lock()
_PROVIDER_CIRCUIT_LOCK = threading.Lock()
_PROVIDER_CIRCUITS: dict[str, dict[str, Any]] = {
    "abuseipdb": {"failures": 0, "opened_until": 0.0, "last_error": "", "circuit_open_since": 0.0},
    "shodan": {"failures": 0, "opened_until": 0.0, "last_error": "", "circuit_open_since": 0.0},
}
try:
    _PROVIDER_CIRCUIT_THRESHOLD = max(1, int(os.getenv("CTI_CIRCUIT_BREAKER_FAILURES", "5")))
except ValueError:
    _PROVIDER_CIRCUIT_THRESHOLD = 5
try:
    _PROVIDER_CIRCUIT_OPEN_SECONDS = max(60, int(os.getenv("CTI_CIRCUIT_BREAKER_SECONDS", "21600")))
except ValueError:
    _PROVIDER_CIRCUIT_OPEN_SECONDS = 21600
try:
    _PROVIDER_HTTP_MAX_ATTEMPTS = max(1, int(os.getenv("CTI_HTTP_MAX_ATTEMPTS", "3")))
except ValueError:
    _PROVIDER_HTTP_MAX_ATTEMPTS = 3
try:
    _PROVIDER_HTTP_BACKOFF_SECONDS = max(0.1, float(os.getenv("CTI_HTTP_BACKOFF_SECONDS", "1.0")))
except ValueError:
    _PROVIDER_HTTP_BACKOFF_SECONDS = 1.0

_RETRYABLE_PROVIDER_HTTP_CODES = {408, 425, 429, 500, 502, 503, 504}

# MITRE ATT&CK mapping (lightweight, no stix2 lib required)
_MITRE_MAP: dict[str, dict[str, Any]] = {
    "credential_stuffing":   {"tactic": "Credential Access",        "technique_id": "T1110",   "technique_name": "Brute Force",                    "subtechnique": "T1110.001"},
    "automated_brute_force": {"tactic": "Credential Access",        "technique_id": "T1110",   "technique_name": "Brute Force",                    "subtechnique": "T1110.001"},
    "dictionary_attack":     {"tactic": "Credential Access",        "technique_id": "T1110",   "technique_name": "Brute Force",                    "subtechnique": "T1110.001"},
    "targeted_attack":       {"tactic": "Initial Access",           "technique_id": "T1190",   "technique_name": "Exploit Public-Facing Application"},
    "scanner":               {"tactic": "Reconnaissance",           "technique_id": "T1046",   "technique_name": "Network Service Scanning"},
    "config_exposure":       {"tactic": "Collection",               "technique_id": "T1213",   "technique_name": "Data from Information Repositories"},
    "env_exposure":          {"tactic": "Collection",               "technique_id": "T1213",   "technique_name": "Data from Information Repositories"},
    "git_exposure":          {"tactic": "Collection",               "technique_id": "T1213",   "technique_name": "Data from Information Repositories"},
    "sqli":                  {"tactic": "Initial Access",           "technique_id": "T1190",   "technique_name": "Exploit Public-Facing Application"},
    "xss":                   {"tactic": "Initial Access",           "technique_id": "T1189",   "technique_name": "Drive-by Compromise"},
    "lfi":                   {"tactic": "Initial Access",           "technique_id": "T1190",   "technique_name": "Exploit Public-Facing Application"},
    "path_traversal":        {"tactic": "Initial Access",           "technique_id": "T1190",   "technique_name": "Exploit Public-Facing Application"},
    "webshell":              {"tactic": "Persistence",              "technique_id": "T1505",   "technique_name": "Server Software Component",      "subtechnique": "T1505.003"},
    "log4shell":             {"tactic": "Initial Access",           "technique_id": "T1190",   "technique_name": "Exploit Public-Facing Application"},
    "user_enumeration":      {"tactic": "Reconnaissance",           "technique_id": "T1087",   "technique_name": "Account Discovery",              "subtechnique": "T1087.004"},
    "plugin_enum":           {"tactic": "Reconnaissance",           "technique_id": "T1592",   "technique_name": "Gather Victim Host Information", "subtechnique": "T1592.002"},
    "xmlrpc_enum":           {"tactic": "Reconnaissance",           "technique_id": "T1592",   "technique_name": "Gather Victim Host Information", "subtechnique": "T1592.002"},
    "version_disclosure":    {"tactic": "Reconnaissance",           "technique_id": "T1592",   "technique_name": "Gather Victim Host Information", "subtechnique": "T1592.002"},
    "dos_amplification":     {"tactic": "Impact",                   "technique_id": "T1498",   "technique_name": "Network Denial of Service"},
    "trackback_spam":        {"tactic": "Impact",                   "technique_id": "T1498",   "technique_name": "Network Denial of Service"},
    "generic_probe":         {"tactic": "Reconnaissance",           "technique_id": "T1595",   "technique_name": "Active Scanning",                "subtechnique": "T1595.001"},
}


def mitre_for_technique(technique: str) -> dict[str, Any]:
    """Return MITRE ATT&CK mapping for a technique tag."""
    return _MITRE_MAP.get(technique, {
        "tactic": "Unknown",
        "technique_id": "T0000",
        "technique_name": technique,
        "subtechnique": None,
    })


# Enrichment cache schema (SQLite)


_ENRICHMENT_EXTRA_COLUMNS: dict[str, str] = {
    "abuse_total_reports": "INTEGER",
    "abuse_last_reported_at": "TEXT",
    "abuse_usage_type": "TEXT",
    "abuse_domain": "TEXT",
    "abuse_checked_at": "TIMESTAMP",
    "shodan_ports": "TEXT",
    "shodan_hostnames": "TEXT",
    "shodan_tags": "TEXT",
    "shodan_vulns": "TEXT",
    "shodan_org": "TEXT",
    "shodan_os": "TEXT",
    "shodan_last_update": "TEXT",
    "shodan_checked_at": "TIMESTAMP",
}


def _ensure_enrichment_table() -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ip_enrichment (
                ip TEXT PRIMARY KEY,
                country TEXT,
                city TEXT,
                region TEXT,
                isp TEXT,
                org TEXT,
                asn TEXT,
                lat REAL,
                lon REAL,
                is_hosting INTEGER,
                is_proxy INTEGER,
                is_vpn INTEGER,
                is_tor INTEGER,
                abuse_score INTEGER,
                blocklist_hits INTEGER,
                enriched_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        # Idempotent column migrations: each ALTER fails on second run, swallow.
        for col, ctype in _ENRICHMENT_EXTRA_COLUMNS.items():
            try:
                conn.execute(f"ALTER TABLE ip_enrichment ADD COLUMN {col} {ctype}")
            except Exception:
                pass

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS correlated_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                ip TEXT NOT NULL,
                source TEXT NOT NULL,
                event_type TEXT NOT NULL,
                details TEXT,
                mitre_technique TEXT,
                mitre_tactic TEXT,
                severity TEXT DEFAULT "low"
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_corr_ip ON correlated_events(ip, ts DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_corr_source ON correlated_events(source, event_type)"
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cti_quota (
                provider TEXT NOT NULL,
                period TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY (provider, period)
            )
            """
        )
        conn.commit()
    finally:
        conn.close()


_ensure_enrichment_table()


# Quota tracking (per-provider daily / monthly counters)


def _quota_today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _quota_month() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m")


def _quota_get(provider: str, period: str) -> int:
    conn = _get_connection()
    try:
        row = conn.execute(
            "SELECT count FROM cti_quota WHERE provider = ? AND period = ?",
            (provider, period),
        ).fetchone()
        return int(row["count"]) if row else 0
    finally:
        conn.close()


def _quota_consume(provider: str, period: str) -> None:
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO cti_quota (provider, period, count) VALUES (?, ?, 1)
            ON CONFLICT(provider, period) DO UPDATE SET count = count + 1
            """,
            (provider, period),
        )
        conn.commit()
    finally:
        conn.close()


def _quota_can_consume_abuseipdb() -> bool:
    if _ABUSEIPDB_DAILY_LIMIT <= 0:
        return False
    return _quota_get("abuseipdb", _quota_today()) < _ABUSEIPDB_DAILY_LIMIT


def _quota_can_consume_shodan() -> bool:
    if _SHODAN_DAILY_LIMIT <= 0 or _SHODAN_MONTHLY_LIMIT <= 0:
        return False
    if _quota_get("shodan", _quota_today()) >= _SHODAN_DAILY_LIMIT:
        return False
    if _quota_get("shodan", _quota_month()) >= _SHODAN_MONTHLY_LIMIT:
        return False
    return True


def get_cti_quota_status() -> dict[str, Any]:
    """Read-only view of today's quota usage for both providers."""
    today = _quota_today()
    month = _quota_month()
    now = time.time()

    def _circuit_info(provider: str) -> dict[str, Any]:
        with _PROVIDER_CIRCUIT_LOCK:
            state = _PROVIDER_CIRCUITS.get(provider, {})
        is_open = float(state.get("opened_until") or 0.0) > now
        open_since = float(state.get("circuit_open_since") or 0.0)
        open_hours = round((now - open_since) / 3600, 1) if (is_open and open_since) else None
        if is_open and open_hours is not None and open_hours >= 1.0:
            logger.warning(
                f"{provider} CTI circuit has been open for {open_hours}h — "
                "check API key validity or network connectivity."
            )
        return {
            "circuit_open": is_open,
            "circuit_open_hours": open_hours,
            "last_error": state.get("last_error", "")[:200] if is_open else None,
        }

    abuseipdb_circuit = _circuit_info("abuseipdb")
    shodan_circuit = _circuit_info("shodan")

    return {
        "abuseipdb": {
            "configured": bool(os.getenv("ABUSEIPDB_KEY", "").strip()),
            "used_today": _quota_get("abuseipdb", today),
            "daily_limit": _ABUSEIPDB_DAILY_LIMIT,
            **abuseipdb_circuit,
        },
        "shodan": {
            "configured": bool(os.getenv("SHODAN_API_KEY", "").strip()),
            "used_today": _quota_get("shodan", today),
            "used_month": _quota_get("shodan", month),
            "daily_limit": _SHODAN_DAILY_LIMIT,
            "monthly_limit": _SHODAN_MONTHLY_LIMIT,
            **shodan_circuit,
        },
    }


def provider_circuit_open(provider: str) -> bool:
    with _PROVIDER_CIRCUIT_LOCK:
        state = _PROVIDER_CIRCUITS.get(provider, {})
        return float(state.get("opened_until") or 0.0) > time.time()


def provider_circuit_note_success(provider: str) -> None:
    with _PROVIDER_CIRCUIT_LOCK:
        state = _PROVIDER_CIRCUITS.setdefault(
            provider,
            {"failures": 0, "opened_until": 0.0, "last_error": ""},
        )
        state["failures"] = 0
        state["opened_until"] = 0.0
        state["last_error"] = ""
        state["circuit_open_since"] = 0.0


def provider_circuit_note_failure(provider: str, error: str) -> None:
    now = time.time()
    with _PROVIDER_CIRCUIT_LOCK:
        state = _PROVIDER_CIRCUITS.setdefault(
            provider,
            {"failures": 0, "opened_until": 0.0, "last_error": ""},
        )
        state["failures"] = int(state.get("failures") or 0) + 1
        state["last_error"] = error[:500]
        if state["failures"] >= _PROVIDER_CIRCUIT_THRESHOLD:
            state["opened_until"] = now + _PROVIDER_CIRCUIT_OPEN_SECONDS
            state["circuit_open_since"] = now
            logger.warning(
                f"{provider} circuit opened for {_PROVIDER_CIRCUIT_OPEN_SECONDS}s after "
                f"{state['failures']} consecutive failures"
            )


def provider_circuit_trip(provider: str, error: str, *, open_seconds: float | None = None) -> None:
    duration = max(60.0, float(open_seconds or _PROVIDER_CIRCUIT_OPEN_SECONDS))
    now = time.time()
    with _PROVIDER_CIRCUIT_LOCK:
        state = _PROVIDER_CIRCUITS.setdefault(
            provider,
            {"failures": 0, "opened_until": 0.0, "last_error": ""},
        )
        state["failures"] = max(int(state.get("failures") or 0), _PROVIDER_CIRCUIT_THRESHOLD)
        state["opened_until"] = max(float(state.get("opened_until") or 0.0), now + duration)
        state["last_error"] = error[:500]
        if not float(state.get("circuit_open_since") or 0.0):
            state["circuit_open_since"] = now
    logger.warning(f"{provider} circuit forced open for {int(duration)}s: {error[:200]}")


def _retry_after_seconds(exc: urllib.error.HTTPError) -> float | None:
    header = exc.headers.get("Retry-After") if exc.headers else None
    if not header:
        return None
    try:
        return max(0.0, float(header))
    except (TypeError, ValueError):
        return None


def _is_retryable_provider_exception(exc: Exception) -> bool:
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in _RETRYABLE_PROVIDER_HTTP_CODES
    if isinstance(exc, TimeoutError | ConnectionResetError):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = exc.reason
        if isinstance(reason, TimeoutError | ConnectionResetError):
            return True
        text = str(reason).lower()
        return any(token in text for token in ("timed out", "timeout", "reset by peer", "temporarily unavailable"))
    text = str(exc).lower()
    return any(token in text for token in ("timed out", "timeout", "reset by peer"))


def _provider_retry_delay(exc: Exception, attempt: int) -> float:
    if isinstance(exc, urllib.error.HTTPError):
        retry_after = _retry_after_seconds(exc)
        if retry_after is not None:
            return min(retry_after, 300.0)
    return min(_PROVIDER_HTTP_BACKOFF_SECONDS * (2 ** attempt), 10.0)


def provider_request_json(
    provider: str,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 8.0,
    max_attempts: int | None = None,
) -> Any:
    attempts = max(1, int(max_attempts or _PROVIDER_HTTP_MAX_ATTEMPTS))
    req_headers = headers or {}
    last_exc: Exception | None = None
    for attempt in range(attempts):
        req = urllib.request.Request(url, headers=req_headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as response:
                return json.loads(response.read())
        except Exception as exc:  # pragma: no cover - covered via callers/tests
            last_exc = exc
            if attempt >= attempts - 1 or not _is_retryable_provider_exception(exc):
                raise
            time.sleep(_provider_retry_delay(exc, attempt))
    assert last_exc is not None
    raise last_exc


def note_provider_http_failure(provider: str, exc: urllib.error.HTTPError) -> None:
    status = int(exc.code)
    reason = str(exc.reason or "")
    error = f"http {status}: {reason}"
    if status in (401, 403):
        provider_circuit_trip(provider, error, open_seconds=24 * 3600)
        return
    if status == 429:
        provider_circuit_trip(provider, error, open_seconds=max(_PROVIDER_CIRCUIT_OPEN_SECONDS, _retry_after_seconds(exc) or 3600))
        return
    provider_circuit_note_failure(provider, error)


# IP enrichment (ip-api.com + optional AbuseIPDB)


def _fetch_ip_api(ip: str) -> dict[str, Any] | None:
    """Query ip-api.com (free, no key, 45 req/min limit)."""
    try:
        fields = "status,country,city,regionName,isp,org,as,lat,lon,proxy,hosting,query"
        url = f"http://ip-api.com/json/{ip}?fields={fields}"
        req = urllib.request.Request(url, headers={"User-Agent": "AISecLab-CTI/1.0"})
        with urllib.request.urlopen(req, timeout=6) as r:
            data = json.loads(r.read())
        if data.get("status") != "success":
            return None
        return {
            "country": data.get("country"),
            "city": data.get("city"),
            "region": data.get("regionName"),
            "isp": data.get("isp"),
            "org": data.get("org"),
            "asn": data.get("as"),
            "lat": data.get("lat"),
            "lon": data.get("lon"),
            "is_proxy": bool(data.get("proxy")),
            "is_hosting": bool(data.get("hosting")),
        }
    except Exception:
        return None


def _fetch_abuseipdb(ip: str) -> dict[str, Any] | None:
    """Query AbuseIPDB if a key is set. Returns enriched dict or None on error.

    Uses verbose=true to surface usage_type, domain, total_reports and last
    reported timestamp, fields the CTI dashboard exposes.
    """
    key = os.getenv("ABUSEIPDB_KEY", "").strip()
    if not key:
        return None
    if provider_circuit_open("abuseipdb"):
        return None
    try:
        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90&verbose"
        data = provider_request_json(
            "abuseipdb",
            url,
            headers={"Key": key, "Accept": "application/json", "User-Agent": "AISecLab-CTI/1.0"},
            timeout=8,
        )["data"]
        provider_circuit_note_success("abuseipdb")
        return {
            "abuse_score": data.get("abuseConfidenceScore"),
            "is_vpn": bool(data.get("isVpn") or data.get("isWhitelisted") is False and data.get("usageType") == "VPN/Proxy"),
            "is_tor": bool(data.get("isTor")),
            "abuse_total_reports": data.get("totalReports"),
            "abuse_last_reported_at": str(data.get("lastReportedAt") or "")[:19] or None,
            "abuse_usage_type": data.get("usageType"),
            "abuse_domain": data.get("domain"),
        }
    except urllib.error.HTTPError as e:
        note_provider_http_failure("abuseipdb", e)
        logger.warning(f"AbuseIPDB HTTP {e.code} for {ip}: {e.reason}")
        return None
    except Exception as e:
        provider_circuit_note_failure("abuseipdb", str(e))
        logger.warning(f"AbuseIPDB lookup failed for {ip}: {e}")
        return None


def _fetch_shodan_host(ip: str) -> dict[str, Any] | None:
    """Query Shodan /shodan/host/{ip} (1 query credit per call).

    Member-tier accounts get this endpoint with per-month credits; quota
    counters in cti_quota guard against accidentally burning them all.
    Returns a normalised dict or None on error / missing key.
    """
    key = os.getenv("SHODAN_API_KEY", "").strip()
    if not key:
        return None
    if provider_circuit_open("shodan"):
        return None
    try:
        url = f"https://api.shodan.io/shodan/host/{ip}?key={key}&minify=true"
        data = provider_request_json(
            "shodan",
            url,
            headers={"User-Agent": "AISecLab-CTI/1.0"},
            timeout=10,
        )
        provider_circuit_note_success("shodan")
    except urllib.error.HTTPError as e:
        # 404 = not in Shodan index; still consume the lookup but record empty
        if e.code == 404:
            provider_circuit_note_success("shodan")
            return {
                "shodan_ports": [],
                "shodan_hostnames": [],
                "shodan_tags": [],
                "shodan_vulns": [],
                "shodan_org": None,
                "shodan_os": None,
                "shodan_last_update": None,
            }
        note_provider_http_failure("shodan", e)
        logger.warning(f"Shodan HTTP {e.code} for {ip}: {e.reason}")
        return None
    except Exception as e:
        provider_circuit_note_failure("shodan", str(e))
        logger.warning(f"Shodan lookup failed for {ip}: {e}")
        return None

    ports = data.get("ports") or []
    hostnames = data.get("hostnames") or []
    tags = data.get("tags") or []
    vulns_raw = data.get("vulns") or []
    if isinstance(vulns_raw, dict):
        vulns_raw = list(vulns_raw.keys())
    return {
        "shodan_ports": sorted({int(p) for p in ports if isinstance(p, (int, str)) and str(p).isdigit()}),
        "shodan_hostnames": list(hostnames)[:5],
        "shodan_tags": list(tags),
        "shodan_vulns": list(vulns_raw)[:25],
        "shodan_org": data.get("org"),
        "shodan_os": data.get("os"),
        "shodan_last_update": str(data.get("last_update") or "")[:19] or None,
    }


def _check_public_blocklists(ip: str) -> int:
    """Check IP against a few public DNS-based blocklists (quick heuristic).
    Returns count of positive hits (0-3).
    """
    hits = 0
    # Reverse IP octets
    try:
        rev = ".".join(reversed(ip.split(".")))
    except ValueError:
        return 0
    # Zen Spamhaus (most reliable)
    bls = [
        f"{rev}.zen.spamhaus.org",
    ]
    import socket
    for bl in bls:
        try:
            socket.gethostbyname(bl)
            hits += 1
        except socket.gaierror:
            pass
        except Exception:
            pass
    return hits


_VALID_IP_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def _read_enrichment_row(ip: str) -> dict[str, Any] | None:
    conn = _get_connection()
    try:
        row = conn.execute("SELECT * FROM ip_enrichment WHERE ip = ?", (ip,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def _decode_shodan_fields(row: dict[str, Any]) -> dict[str, Any]:
    """Convert JSON-encoded Shodan fields back to lists for templates/exports."""
    for col in ("shodan_ports", "shodan_hostnames", "shodan_tags", "shodan_vulns"):
        raw = row.get(col)
        if isinstance(raw, str) and raw:
            try:
                row[col] = json.loads(raw)
            except Exception:
                row[col] = []
        elif raw is None:
            row[col] = []
    return row


def _upsert_base_enrichment(ip: str, base: dict[str, Any]) -> None:
    """Insert/update the geo + DNSBL portion of the row only."""
    conn = _get_connection()
    try:
        conn.execute(
            """
            INSERT INTO ip_enrichment (
                ip, country, city, region, isp, org, asn, lat, lon,
                is_hosting, is_proxy, is_vpn, is_tor, blocklist_hits, enriched_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(ip) DO UPDATE SET
                country=excluded.country, city=excluded.city, region=excluded.region,
                isp=excluded.isp, org=excluded.org, asn=excluded.asn,
                lat=excluded.lat, lon=excluded.lon,
                is_hosting=excluded.is_hosting, is_proxy=excluded.is_proxy,
                blocklist_hits=excluded.blocklist_hits,
                enriched_at=excluded.enriched_at
            """,
            (
                ip,
                base.get("country"),
                base.get("city"),
                base.get("region"),
                base.get("isp"),
                base.get("org"),
                base.get("asn"),
                base.get("lat"),
                base.get("lon"),
                int(bool(base.get("is_hosting"))),
                int(bool(base.get("is_proxy"))),
                int(bool(base.get("is_vpn", False))),
                int(bool(base.get("is_tor", False))),
                int(base.get("blocklist_hits", 0)),
                base.get("enriched_at"),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _upsert_abuseipdb(ip: str, data: dict[str, Any]) -> None:
    """Persist the AbuseIPDB-derived fields for an existing row."""
    conn = _get_connection()
    try:
        # Ensure a row exists so UPDATE has a target.
        # Explicit NULL avoids the DEFAULT CURRENT_TIMESTAMP firing; otherwise
        # a row created here would look "fresh" to enrich_ip() and skip the
        # cheap geoloc/DNSBL fetch on its next read.
        conn.execute("INSERT OR IGNORE INTO ip_enrichment (ip, enriched_at) VALUES (?, NULL)", (ip,))
        conn.execute(
            """
            UPDATE ip_enrichment SET
                abuse_score = ?,
                is_vpn = COALESCE(?, is_vpn),
                is_tor = COALESCE(?, is_tor),
                abuse_total_reports = ?,
                abuse_last_reported_at = ?,
                abuse_usage_type = ?,
                abuse_domain = ?,
                abuse_checked_at = ?
            WHERE ip = ?
            """,
            (
                data.get("abuse_score"),
                int(data["is_vpn"]) if "is_vpn" in data else None,
                int(data["is_tor"]) if "is_tor" in data else None,
                data.get("abuse_total_reports"),
                data.get("abuse_last_reported_at"),
                data.get("abuse_usage_type"),
                data.get("abuse_domain"),
                datetime.now(timezone.utc).isoformat(),
                ip,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def _upsert_shodan(ip: str, data: dict[str, Any]) -> None:
    """Persist Shodan-derived fields for an existing row."""
    conn = _get_connection()
    try:
        # Explicit NULL avoids the DEFAULT CURRENT_TIMESTAMP firing; otherwise
        # a row created here would look "fresh" to enrich_ip() and skip the
        # cheap geoloc/DNSBL fetch on its next read.
        conn.execute("INSERT OR IGNORE INTO ip_enrichment (ip, enriched_at) VALUES (?, NULL)", (ip,))
        conn.execute(
            """
            UPDATE ip_enrichment SET
                shodan_ports = ?,
                shodan_hostnames = ?,
                shodan_tags = ?,
                shodan_vulns = ?,
                shodan_org = ?,
                shodan_os = ?,
                shodan_last_update = ?,
                shodan_checked_at = ?
            WHERE ip = ?
            """,
            (
                json.dumps(data.get("shodan_ports") or []),
                json.dumps(data.get("shodan_hostnames") or []),
                json.dumps(data.get("shodan_tags") or []),
                json.dumps(data.get("shodan_vulns") or []),
                data.get("shodan_org"),
                data.get("shodan_os"),
                data.get("shodan_last_update"),
                datetime.now(timezone.utc).isoformat(),
                ip,
            ),
        )
        conn.commit()
    finally:
        conn.close()


def enrich_ip(ip: str, force: bool = False) -> dict[str, Any]:
    """Return cached enrichment + cheap geoloc/DNSBL refresh.

    Cheap-only by design: AbuseIPDB and Shodan are NOT called from here. They
    burn paid quotas, so they live behind enrich_ip_external() which gates on
    noisy-IP heuristics + per-day counters.
    """
    if not _VALID_IP_RE.match(ip):
        return {"ip": ip, "error": "invalid IPv4"}

    cached = _read_enrichment_row(ip)
    fresh = False
    if cached and not force and cached.get("enriched_at"):
        try:
            ts = datetime.fromisoformat(str(cached["enriched_at"]).replace("Z", "+00:00"))
            if ts.tzinfo is None:
                ts = ts.replace(tzinfo=timezone.utc)
            fresh = (datetime.now(timezone.utc) - ts) < timedelta(hours=_ENRICHMENT_TTL_HOURS)
        except Exception:
            fresh = False

    if fresh:
        return _decode_shodan_fields(dict(cached))

    base: dict[str, Any] = {"ip": ip}
    ip_api = _fetch_ip_api(ip)
    if ip_api:
        base.update(ip_api)
    base["blocklist_hits"] = _check_public_blocklists(ip)
    base["enriched_at"] = datetime.now(timezone.utc).isoformat()
    _upsert_base_enrichment(ip, base)

    merged = _read_enrichment_row(ip) or base
    return _decode_shodan_fields(dict(merged))


def _is_external_due(checked_at: Any, ttl_hours: int) -> bool:
    """True when we should re-query the external provider for this IP."""
    if not checked_at:
        return True
    try:
        ts = datetime.fromisoformat(str(checked_at).replace("Z", "+00:00"))
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - ts) >= timedelta(hours=ttl_hours)
    except Exception:
        return True


def enrich_ip_external(
    ip: str,
    *,
    want_abuseipdb: bool = True,
    want_shodan: bool = False,
    force: bool = False,
) -> dict[str, Any]:
    """Top up an IP's enrichment with AbuseIPDB / Shodan, respecting quota + TTL.

    - AbuseIPDB: 24h cache, daily counter (default 900/day, well under the 1k
      free-tier ceiling).
    - Shodan: 7-day cache, daily + monthly counters (member tier ≈ 100/month).
    """
    if not _VALID_IP_RE.match(ip):
        return {"ip": ip, "error": "invalid IPv4"}

    cached = _read_enrichment_row(ip) or {}

    with _EXTERNAL_FETCH_LOCK:
        if want_abuseipdb and (force or _is_external_due(cached.get("abuse_checked_at"), _ABUSEIPDB_TTL_HOURS)):
            if (
                os.getenv("ABUSEIPDB_KEY", "").strip()
                and _quota_can_consume_abuseipdb()
                and not provider_circuit_open("abuseipdb")
            ):
                data = _fetch_abuseipdb(ip)
                if data is not None:
                    _upsert_abuseipdb(ip, data)
                    _quota_consume("abuseipdb", _quota_today())

        if want_shodan and (force or _is_external_due(cached.get("shodan_checked_at"), _SHODAN_TTL_HOURS)):
            if (
                os.getenv("SHODAN_API_KEY", "").strip()
                and _quota_can_consume_shodan()
                and not provider_circuit_open("shodan")
            ):
                data = _fetch_shodan_host(ip)
                if data is not None:
                    _upsert_shodan(ip, data)
                    # Shodan member tier counts both daily + monthly buckets.
                    _quota_consume("shodan", _quota_today())
                    _quota_consume("shodan", _quota_month())

    return _decode_shodan_fields(dict(_read_enrichment_row(ip) or {"ip": ip}))


# Noisy-IP heuristic (gates external API calls)


def _is_noisy_ip(
    ip_events: list[dict[str, Any]] | None,
    *,
    blocklist_hits: int = 0,
    threat_level: str | None = None,
) -> bool:
    """True for IPs worth spending an external CTI lookup on.

    Quota is precious (1k/day AbuseIPDB, ~100/month Shodan), so cheap, lightly
    active scanners stay un-enriched and only the loud / multi-vector / DNSBL-
    listed offenders get an extra round-trip.
    """
    if blocklist_hits and blocklist_hits >= 1:
        return True
    if threat_level in ("high", "critical"):
        return True
    if not ip_events:
        return False
    sources = {ev.get("source") for ev in ip_events if ev.get("source")}
    if len(sources) >= 2:
        return True
    if len(ip_events) >= 5:
        return True
    if any(ev.get("severity") in ("high", "medium") for ev in ip_events):
        return True
    return False


# Correlation engine


_AUTH_FAIL_RE = re.compile(r"Failed\s+\w+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([\d.]+)")
_AUTH_INVALID_RE = re.compile(r"Invalid user\s+(\S+)\s+from\s+([\d.]+)")
_AUTH_ACCEPT_RE = re.compile(r"Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+([\d.]+)")
_AUTH_ISO_RE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
_AUTH_SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})")


def _load_auth_events(hours: int = 24, ip_filter: str | None = None) -> list[dict[str, Any]]:
    """Stream failed/accepted SSH events from auth.log files.

    Streaming line-by-line keeps peak RAM ≈ O(line size) instead of O(file size);
    multiple workers calling this concurrently no longer multiply the auth.log
    size by the worker count in resident memory.

    When `ip_filter` is set, only that IP's events are returned and a cheap
    substring pre-check skips the regex/timestamp work for every non-matching
    line. The IP is written verbatim into the log line, so a matching event
    always contains it as a substring; the pre-check never drops a real hit.
    """
    import glob as _glob

    files: list[str] = []
    for g in ("/var/log/auth.log*", "/var/log/secure*"):
        files.extend(_glob.glob(g))
    files.sort(key=lambda x: os.path.getmtime(x), reverse=True)

    events: list[dict[str, Any]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    current_year = datetime.now().year

    for path in files:
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if ip_filter is not None and ip_filter not in line:
                        continue
                    m_iso = _AUTH_ISO_RE.search(line)
                    if m_iso:
                        try:
                            ts = datetime.fromisoformat(m_iso.group(1)).replace(tzinfo=timezone.utc)
                        except ValueError:
                            continue
                    else:
                        m_sys = _AUTH_SYSLOG_RE.search(line)
                        if not m_sys:
                            continue
                        try:
                            ts = datetime.strptime(m_sys.group(1), "%b %d %H:%M:%S").replace(year=current_year, tzinfo=timezone.utc)
                        except ValueError:
                            continue

                    if ts < cutoff:
                        continue

                    m = _AUTH_FAIL_RE.search(line) or _AUTH_INVALID_RE.search(line)
                    if m and (ip_filter is None or m.group(2) == ip_filter):
                        events.append({
                            "ts": ts,
                            "ip": m.group(2),
                            "source": "auth.log",
                            "event_type": "ssh_fail",
                            "details": json.dumps({"user": m.group(1)}),
                            "mitre_technique": "T1110",
                            "mitre_tactic": "Credential Access",
                            "severity": "medium",
                        })
                        continue

                    m = _AUTH_ACCEPT_RE.search(line)
                    if m and (ip_filter is None or m.group(3) == ip_filter):
                        events.append({
                            "ts": ts,
                            "ip": m.group(3),
                            "source": "auth.log",
                            "event_type": "ssh_accept",
                            "details": json.dumps({"user": m.group(2), "method": m.group(1)}),
                            "mitre_technique": "T1078",
                            "mitre_tactic": "Initial Access",
                            "severity": "high",
                        })
        except Exception as e:
            logger.warning(f"auth.log read failed for {path}: {e}")

    return events


def _load_honeypot_raw_events_for_ip(ip: str, hours: int = 24) -> list[dict[str, Any]]:
    """Load raw honeypot NDJSON records for a specific IP (for AI feature extraction)."""
    hp_path = honeypot_log_path()
    if hp_path is None:
        return []

    events: list[dict[str, Any]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    with hp_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if ip not in line:  # cheap pre-check: skip json.loads for non-matching lines
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            if str(rec.get("src_ip", "")) != ip:
                continue
            ts_str = rec.get("ts", "")
            if not ts_str:
                continue
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except Exception:
                continue
            if ts < cutoff:
                continue
            events.append(rec)

    return events


def _load_honeypot_raw_events_by_ip(hours: int = 24) -> dict[str, list[dict[str, Any]]]:
    """Load raw honeypot NDJSON events grouped by source IP in a single pass.

    Used by the CTI summary so we never re-parse the file once per attacker
    (previously: 50 IPs × full file scan = O(N × file_size) work).
    """
    hp_path = honeypot_log_path()
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    if hp_path is None:
        return by_ip

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    with hp_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts_str = rec.get("ts", "")
            if not ts_str:
                continue
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except Exception:
                continue
            if ts < cutoff:
                continue
            ip = str(rec.get("src_ip", ""))
            if ip:
                by_ip[ip].append(rec)
    return by_ip


def _load_honeypot_events(hours: int = 24, ip_filter: str | None = None) -> list[dict[str, Any]]:
    """Load honeypot events with MITRE mapping.

    When `ip_filter` is set, a substring pre-check skips `json.loads` for every
    line that cannot belong to that IP (src_ip is written verbatim, so a real
    record always contains it), turning a full-file parse into O(matching lines).
    """
    hp_path = honeypot_log_path()
    if hp_path is None:
        return []

    events: list[dict[str, Any]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    with hp_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if ip_filter is not None and ip_filter not in line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts_str = rec.get("ts", "")
            if not ts_str:
                continue
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except Exception:
                continue
            if ts < cutoff:
                continue

            ip = rec.get("src_ip", "")
            if ip_filter is not None and str(ip) != ip_filter:
                continue
            event = rec.get("event", "")
            technique = rec.get("technique", "generic_probe")
            mitre = mitre_for_technique(technique)

            severity = "low"
            if event == "login_attempt":
                severity = "medium"
            elif technique in ("sqli", "xss", "webshell", "log4shell"):
                severity = "high"

            events.append({
                "ts": ts,
                "ip": ip,
                "source": "honeypot",
                "event_type": event,
                "details": json.dumps({
                    "path": rec.get("path"),
                    "technique": technique,
                    "tool": rec.get("tool_fingerprint"),
                    "username": rec.get("username"),
                }),
                "mitre_technique": mitre["technique_id"],
                "mitre_tactic": mitre["tactic"],
                "severity": severity,
            })

    return events


def _load_port_monitor_events(hours: int = 24, ip_filter: str | None = None) -> list[dict[str, Any]]:
    """Load port-monitor scan events.

    `ip_filter` enables the same substring pre-check as the honeypot loader so a
    single-IP lookup does not JSON-parse the whole (multi-MB) scan log.
    """
    # Unset PORT_MONITOR_LOG means the port-monitor feed is unavailable; an
    # empty default would resolve to the cwd, not "off".
    _pm_log_env = os.getenv("PORT_MONITOR_LOG")
    pm_path = Path(_pm_log_env) if _pm_log_env else None
    if pm_path is None or not pm_path.exists():
        return []

    events: list[dict[str, Any]] = []
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)

    with pm_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if ip_filter is not None and ip_filter not in line:
                continue
            try:
                rec = json.loads(line)
            except Exception:
                continue
            ts_str = rec.get("ts", "")
            if not ts_str:
                continue
            try:
                ts = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
            except Exception:
                continue
            if ts < cutoff:
                continue

            ip = rec.get("src_ip", "")
            if ip_filter is not None and str(ip) != ip_filter:
                continue
            dst_port = int(rec.get("dst_port", 0))
            service = rec.get("service", str(dst_port))

            events.append({
                "ts": ts,
                "ip": ip,
                "source": "port_monitor",
                "event_type": "port_probe",
                "details": json.dumps({"port": dst_port, "service": service, "payload_len": rec.get("data_len", 0)}),
                "mitre_technique": "T1046",
                "mitre_tactic": "Reconnaissance",
                "severity": "low",
            })

    return events


def build_correlation_index(hours: int = 24, persist: bool = True) -> dict[str, list[dict[str, Any]]]:
    """Aggregate all events by IP and optionally persist to SQLite.
    Returns {ip: [events...]} sorted by ts descending.
    """
    all_events = (
        _load_auth_events(hours=hours)
        + _load_honeypot_events(hours=hours)
        + _load_port_monitor_events(hours=hours)
    )

    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in all_events:
        by_ip[ev["ip"]].append(ev)

    # Sort each list by timestamp descending
    for ip in by_ip:
        by_ip[ip].sort(key=lambda x: x["ts"], reverse=True)

    if persist:
        conn = _get_connection()
        try:
            # Clear old window to avoid bloat
            cutoff = datetime.now(timezone.utc) - timedelta(hours=hours + 1)
            conn.execute("DELETE FROM correlated_events WHERE ts < ?", (cutoff.isoformat(),))
            for ev in all_events:
                conn.execute(
                    """
                    INSERT INTO correlated_events (ts, ip, source, event_type, details, mitre_technique, mitre_tactic, severity)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ev["ts"].isoformat(),
                        ev["ip"],
                        ev["source"],
                        ev["event_type"],
                        ev["details"],
                        ev["mitre_technique"],
                        ev["mitre_tactic"],
                        ev["severity"],
                    ),
                )
            conn.commit()
        finally:
            conn.close()

    return dict(by_ip)


# Unified timeline per IP


def get_ip_timeline(ip: str, hours: int = 24) -> list[dict[str, Any]]:
    """Return a unified timeline of all events for a given IP (loaded from source logs).

    `ts` is serialised to ISO string before returning so callers can pass the
    list straight to JSONResponse without a custom encoder.
    """
    all_events = (
        _load_auth_events(hours=hours, ip_filter=ip)
        + _load_honeypot_events(hours=hours, ip_filter=ip)
        + _load_port_monitor_events(hours=hours, ip_filter=ip)
    )
    ip_events = [ev for ev in all_events if ev["ip"] == ip]
    ip_events.sort(key=lambda x: x["ts"], reverse=True)
    return [
        {**ev, "ts": ev["ts"].isoformat() if hasattr(ev.get("ts"), "isoformat") else ev.get("ts")}
        for ev in ip_events
    ]


# Attacker profile (merged)


def get_attacker_profile(ip: str, hours: int = 168) -> dict[str, Any]:
    """Build a rich attacker profile from all sources + enrichment.

    The detail page is the right place to spend a Shodan credit: a human is
    actively investigating this IP and we cache the result for 7 days.
    """
    base_enrichment = enrich_ip(ip)
    profile: dict[str, Any] = {"ip": ip, "enrichment": base_enrichment}
    timeline = get_ip_timeline(ip, hours=hours)
    profile["timeline"] = timeline
    profile["event_count_7d"] = len(timeline)

    sources = defaultdict(int)
    techniques: set[str] = set()
    tactics: set[str] = set()
    severities = defaultdict(int)
    for ev in timeline:
        sources[ev["source"]] += 1
        if ev["mitre_technique"]:
            techniques.add(ev["mitre_technique"])
        if ev["mitre_tactic"]:
            tactics.add(ev["mitre_tactic"])
        severities[ev["severity"]] += 1

    profile["sources"] = dict(sources)
    profile["mitre_techniques"] = sorted(list(techniques))
    profile["mitre_tactics"] = sorted(list(tactics))
    profile["severity_breakdown"] = dict(severities)

    # Cross-source correlation score
    profile["multi_vector"] = len(sources) >= 2
    profile["threat_level"] = "critical" if severities.get("high", 0) > 0 else "high" if severities.get("medium", 0) > 2 else "medium" if len(timeline) > 0 else "low"

    # The detail page = explicit human investigation. Always run AbuseIPDB
    # (24h TTL caps repeat clicks at 1 credit/day) so the score is never blank
    # when an analyst opens an IP. Shodan still gates on noisy + monthly cap.
    is_noisy = _is_noisy_ip(
        timeline,
        blocklist_hits=int(base_enrichment.get("blocklist_hits") or 0),
        threat_level=profile["threat_level"],
    )
    external = enrich_ip_external(ip, want_abuseipdb=True, want_shodan=is_noisy)
    if external and not external.get("error"):
        profile["enrichment"] = external

    # AI behavioral analysis (from cache / SOC pre-computation)
    from defensestack.external_ai_detector import get_or_compute_ai_profile
    ssh_ai = get_or_compute_ai_profile(ip)

    # Honeypot-specific AI analysis
    hp_raw = _load_honeypot_raw_events_for_ip(ip, hours=hours)
    hp_ai = get_or_compute_ai_profile(ip, source="honeypot", events=hp_raw) if hp_raw else {}

    # Merge: pick highest score; if equal, merge signals
    ai_analysis = ssh_ai
    if (hp_ai.get("ai_score") or 0) > (ssh_ai.get("ai_score") or 0):
        ai_analysis = hp_ai
    elif hp_ai and (hp_ai.get("ai_score") or 0) == (ssh_ai.get("ai_score") or 0):
        merged_signals = list(set(ssh_ai.get("top_signals", []) + hp_ai.get("top_signals", [])))
        ai_analysis = {**ssh_ai, "top_signals": merged_signals[:5]}
    profile["ai_analysis"] = ai_analysis

    return profile


# Global CTI summary


def _build_profile_from_data(
    ip: str,
    ip_events: list[dict[str, Any]],
    hp_raw_events: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build an attacker profile from already-loaded events. Performs no log I/O.

    Mirrors get_attacker_profile() but reuses the in-memory event lists prepared
    by _compute_cti_summary so 50 IPs share one pass over the source files.
    Enrichment + AI lookups still hit their own SQLite/memory caches.
    """
    from defensestack.external_ai_detector import get_or_compute_ai_profile

    profile: dict[str, Any] = {"ip": ip, "enrichment": enrich_ip(ip)}
    # Serialise ts to ISO string up-front: events flow into JSONResponse via
    # /api/cti/summary, and the default JSON encoder rejects datetime objects.
    profile["timeline"] = [
        {**ev, "ts": ev["ts"].isoformat() if hasattr(ev.get("ts"), "isoformat") else ev.get("ts")}
        for ev in ip_events
    ]
    profile["event_count_7d"] = len(ip_events)

    sources: defaultdict[str, int] = defaultdict(int)
    techniques: set[str] = set()
    tactics: set[str] = set()
    severities: defaultdict[str, int] = defaultdict(int)
    for ev in ip_events:
        sources[ev["source"]] += 1
        if ev.get("mitre_technique"):
            techniques.add(ev["mitre_technique"])
        if ev.get("mitre_tactic"):
            tactics.add(ev["mitre_tactic"])
        severities[ev.get("severity", "low")] += 1

    profile["sources"] = dict(sources)
    profile["mitre_techniques"] = sorted(techniques)
    profile["mitre_tactics"] = sorted(tactics)
    profile["severity_breakdown"] = dict(severities)
    profile["multi_vector"] = len(sources) >= 2
    profile["threat_level"] = (
        "critical" if severities.get("high", 0) > 0
        else "high" if severities.get("medium", 0) > 2
        else "medium" if ip_events else "low"
    )

    # Background CTI loop tops up AbuseIPDB only (preserve scarce Shodan credits
    # for human investigation in /cti/attacker/{ip}). Quota + 24h TTL guard.
    base_blocklist = int(profile["enrichment"].get("blocklist_hits") or 0)
    if _is_noisy_ip(ip_events, blocklist_hits=base_blocklist, threat_level=profile["threat_level"]):
        external = enrich_ip_external(ip, want_abuseipdb=True, want_shodan=False)
        if external and not external.get("error"):
            profile["enrichment"] = external

    ssh_ai = get_or_compute_ai_profile(ip)
    hp_ai = (
        get_or_compute_ai_profile(ip, source="honeypot", events=hp_raw_events)
        if hp_raw_events else {}
    )
    ai_analysis = ssh_ai
    if (hp_ai.get("ai_score") or 0) > (ssh_ai.get("ai_score") or 0):
        ai_analysis = hp_ai
    elif hp_ai and (hp_ai.get("ai_score") or 0) == (ssh_ai.get("ai_score") or 0):
        merged_signals = list(set(ssh_ai.get("top_signals", []) + hp_ai.get("top_signals", [])))
        ai_analysis = {**ssh_ai, "top_signals": merged_signals[:5]}
    profile["ai_analysis"] = ai_analysis

    return profile


def _compute_cti_summary(hours: int = 24) -> dict[str, Any]:
    """Compute global CTI dashboard data (expensive, called by background thread).

    Loads each source log file exactly once, then derives all top-50 attacker
    profiles from the in-memory aggregates. Earlier versions invoked
    get_attacker_profile() per IP, each call re-streaming auth.log + honeypot
    + port-monitor; at 116 MB of port_monitor.ndjson × 50 IPs × 10 threads
    parallel, that was the dominant source of OOM kills.
    """
    auth_events = _load_auth_events(hours=hours)
    hp_events = _load_honeypot_events(hours=hours)
    pm_events = _load_port_monitor_events(hours=hours)
    all_events = auth_events + hp_events + pm_events

    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for ev in all_events:
        by_ip[ev["ip"]].append(ev)
    for ip in by_ip:
        by_ip[ip].sort(key=lambda x: x["ts"], reverse=True)

    hp_raw_by_ip = _load_honeypot_raw_events_by_ip(hours=hours)
    now = datetime.now(timezone.utc)

    top_ips = sorted(by_ip.keys(), key=lambda x: len(by_ip[x]), reverse=True)[:50]

    profiles: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=4, thread_name_prefix="cti-build") as executor:
        futures = {
            executor.submit(_build_profile_from_data, ip, by_ip[ip], hp_raw_by_ip.get(ip, [])): ip
            for ip in top_ips
        }
        for future in as_completed(futures):
            try:
                profiles.append(future.result())
            except Exception as e:
                logger.warning(f"Profile failed for {futures[future]}: {e}")

    profiles.sort(
        key=lambda p: (
            -(p.get("ai_analysis", {}).get("ai_score") or 0),
            -(p.get("event_count_7d") or 0),
        )
    )

    all_events: list[dict[str, Any]] = []
    for evts in by_ip.values():
        all_events.extend(evts)

    techniques: defaultdict[str, int] = defaultdict(int)
    tactics: defaultdict[str, int] = defaultdict(int)
    countries: defaultdict[str, int] = defaultdict(int)
    for prof in profiles:
        for t in prof["mitre_techniques"]:
            techniques[t] += 1
        for t in prof["mitre_tactics"]:
            tactics[t] += 1
        c = prof["enrichment"].get("country")
        if c:
            countries[c] += 1

    return {
        "window_hours": hours,
        "generated_at": now.isoformat(),
        "total_unique_attackers": len(by_ip),
        "total_events": len(all_events),
        "multi_vector_count": sum(1 for p in profiles if p["multi_vector"]),
        "top_countries": sorted([{"country": c, "count": n} for c, n in countries.items()], key=lambda x: x["count"], reverse=True)[:10],
        "top_techniques": sorted([{"technique": t, "count": n} for t, n in techniques.items()], key=lambda x: x["count"], reverse=True)[:10],
        "top_tactics": sorted([{"tactic": t, "count": n} for t, n in tactics.items()], key=lambda x: x["count"], reverse=True)[:10],
        "profiles": profiles,
    }


_CTI_COMPUTING = False


def _empty_cti_summary(hours: int = 24) -> dict[str, Any]:
    return {
        "window_hours": hours, "generated_at": "", "total_unique_attackers": 0,
        "total_events": 0, "multi_vector_count": 0,
        "top_countries": [], "top_techniques": [], "top_tactics": [], "profiles": [],
    }


def _refresh_cti_cache_once(hours: int = 24) -> None:
    global _CTI_CACHE, _CTI_COMPUTING
    try:
        result = _compute_cti_summary(hours=hours)
        with _CTI_CACHE_LOCK:
            _CTI_CACHE = result
        _save_cti_cache_to_db(result)
    except Exception as exc:
        logger.warning(f"CTI cold-start compute failed: {exc}")
    finally:
        with _CTI_CACHE_LOCK:
            _CTI_COMPUTING = False


def get_cti_summary(hours: int = 24) -> dict[str, Any]:
    """Return CTI data from cache.

    On cold start: loads from DB snapshot if fresh.  A missing snapshot is
    computed in a single background worker so the CTI route remains usable.
    """
    global _CTI_COMPUTING, _CTI_CACHE
    with _CTI_CACHE_LOCK:
        if _CTI_CACHE:
            return _CTI_CACHE

    # Cold start: try DB snapshot first (instant)
    db_cache = _load_cti_cache_from_db()
    if db_cache:
        with _CTI_CACHE_LOCK:
            _CTI_CACHE = db_cache
        return db_cache

    with _CTI_CACHE_LOCK:
        if not _CTI_COMPUTING:
            _CTI_COMPUTING = True
            threading.Thread(
                target=_refresh_cti_cache_once,
                args=(hours,),
                daemon=True,
                name="cti-cold-start",
            ).start()
    return {**_empty_cti_summary(hours), "computing": True}


def _save_cti_cache_to_db(data: dict[str, Any]) -> None:
    """Persist CTI cache dict to SQLite for instant recovery after restart."""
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
            ("cti", json.dumps(data, default=str)),
        )
        conn.commit()
        conn.close()
    except Exception as e:
        logger.warning(f"CTI cache DB save failed: {e}")


def _load_cti_cache_from_db() -> dict[str, Any] | None:
    """Load last CTI cache snapshot from SQLite if fresh (< 24 hours).

    The TTL is intentionally generous: under OOM-restart loops the background
    refresh thread may not finish a single compute for hours, and serving
    yesterday's snapshot is far better than serving an empty page.
    """
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        row = conn.execute(
            "SELECT data_json FROM cache_snapshots WHERE cache_name = ? AND datetime(cached_at) >= datetime('now', '-24 hours')",
            ("cti",),
        ).fetchone()
        conn.close()
        if row and row["data_json"]:
            return json.loads(row["data_json"])
    except Exception as e:
        logger.warning(f"CTI cache DB load failed: {e}")
    return None


# Attempt to warm cache from DB on module import
_db_cti = _load_cti_cache_from_db()
if _db_cti:
    with _CTI_CACHE_LOCK:
        _CTI_CACHE = _db_cti
    logger.info("CTI cache warmed from DB snapshot")


def _cti_refresh_loop() -> None:
    global _CTI_CACHE
    while True:
        try:
            result = _compute_cti_summary(hours=24)
            with _CTI_CACHE_LOCK:
                _CTI_CACHE = result
        except Exception as e:
            logger.warning(f"CTI background refresh failed: {e}")
        time.sleep(_CTI_TTL)


# Disabled under the test suite (AISEC_DISABLE_BG_REFRESH): the loop hits the
# shared DB on a timer and races the recovery tests that repoint DB_PATH at a
# malformed file. Production leaves the flag unset.
if os.getenv("AISEC_DISABLE_BG_REFRESH") != "1":
    threading.Thread(target=_cti_refresh_loop, daemon=True, name="cti-bg").start()


# Exports


def export_stix_ip_profile(ip: str) -> dict[str, Any]:
    """Generate a STIX 2.1 Observed-Data + Indicator bundle for one IP."""
    import uuid
    prof = get_attacker_profile(ip)
    bundle_id = f"bundle--{uuid.uuid4()}"
    sdos: list[dict[str, Any]] = []

    # Indicator
    ind_id = f"indicator--{uuid.uuid4()}"
    pattern = f"[ipv4-addr:value = '{ip}']"
    labels = ["malicious-activity"] if prof["threat_level"] in ("high", "critical") else ["anomalous-activity"]
    sdos.append({
        "type": "indicator",
        "id": ind_id,
        "created": prof["enrichment"].get("enriched_at", datetime.now(timezone.utc).isoformat()),
        "modified": prof["enrichment"].get("enriched_at", datetime.now(timezone.utc).isoformat()),
        "name": f"AISecLab attacker {ip}",
        "description": f"Attacker profile from AISecLab. Level: {prof['threat_level']}. Events: {prof['event_count_7d']}",
        "pattern": pattern,
        "pattern_type": "stix",
        "valid_from": datetime.now(timezone.utc).isoformat(),
        "labels": labels,
        "confidence": 75 if prof["multi_vector"] else 50,
    })

    # Observed Data
    obs_id = f"observed-data--{uuid.uuid4()}"
    refs: list[str] = []
    ip_ref = f"ipv4-addr--{uuid.uuid4()}"
    sdos.append({
        "type": "ipv4-addr",
        "id": ip_ref,
        "value": ip,
    })
    refs.append(ip_ref)

    if prof["enrichment"].get("lat") and prof["enrichment"].get("lon"):
        loc_ref = f"location--{uuid.uuid4()}"
        sdos.append({
            "type": "location",
            "id": loc_ref,
            "latitude": prof["enrichment"]["lat"],
            "longitude": prof["enrichment"]["lon"],
            "country": prof["enrichment"].get("country"),
            "city": prof["enrichment"].get("city"),
        })
        refs.append(loc_ref)

    sdos.append({
        "type": "observed-data",
        "id": obs_id,
        "created": datetime.now(timezone.utc).isoformat(),
        "modified": datetime.now(timezone.utc).isoformat(),
        "first_observed": prof["timeline"][-1]["ts"] if prof["timeline"] else datetime.now(timezone.utc).isoformat(),
        "last_observed": prof["timeline"][0]["ts"] if prof["timeline"] else datetime.now(timezone.utc).isoformat(),
        "number_observed": prof["event_count_7d"],
        "object_refs": refs,
    })

    return {
        "type": "bundle",
        "id": bundle_id,
        "spec_version": "2.1",
        "objects": sdos + [{"type": "indicator", **sdos[0]}],
    }


def export_misp_event(ip: str) -> dict[str, Any]:
    """Generate a MISP JSON event for one IP."""
    prof = get_attacker_profile(ip)
    enc = prof["enrichment"]
    attributes: list[dict[str, Any]] = []
    attributes.append({"type": "ip-dst", "value": ip, "category": "Network activity", "to_ids": True})

    for t in prof["mitre_techniques"]:
        attributes.append({"type": "mitre-attack-pattern", "value": t, "category": "Attribution", "to_ids": False})

    if enc.get("country"):
        attributes.append({"type": "country", "value": enc["country"], "category": "Attribution", "to_ids": False})

    # AbuseIPDB enrichment
    if enc.get("abuse_score") is not None:
        attributes.append({
            "type": "text",
            "value": f"AbuseIPDB confidence={enc['abuse_score']} reports={enc.get('abuse_total_reports') or 0}",
            "category": "External analysis", "to_ids": False,
        })
    if enc.get("abuse_domain"):
        attributes.append({"type": "domain", "value": enc["abuse_domain"], "category": "Attribution", "to_ids": False})

    # Shodan enrichment: open ports + CVEs spotted
    for vuln in (enc.get("shodan_vulns") or [])[:25]:
        if isinstance(vuln, str) and vuln.upper().startswith("CVE-"):
            attributes.append({"type": "vulnerability", "value": vuln, "category": "External analysis", "to_ids": False})
    for port in (enc.get("shodan_ports") or [])[:25]:
        attributes.append({"type": "port", "value": str(port), "category": "Network activity", "to_ids": False})
    for host in (enc.get("shodan_hostnames") or [])[:5]:
        attributes.append({"type": "hostname", "value": host, "category": "Network activity", "to_ids": True})

    return {
        "Event": {
            "info": f"AISecLab attacker profile {ip}",
            "threat_level_id": 1 if prof["threat_level"] == "critical" else 2 if prof["threat_level"] == "high" else 3,
            "analysis": 2,
            "distribution": 1,
            "Attribute": attributes,
            "Tag": [{"name": "AISecLab:automated-detection"}],
        }
    }


def export_csv_enriched(hours: int = 24) -> str:
    """Generate an enriched CSV of all attacker IPs in the window.

    Builds every row from one pass over the source logs, the same way
    `_compute_cti_summary` does. This used to call `get_attacker_profile(ip)`
    per IP, which re-parsed the honeypot log for each one and, worse, called
    `enrich_ip_external(want_abuseipdb=True)` unconditionally behind a global
    lock: on a 133-IP window that is 133 serialised calls against a 1000/day
    free-tier ceiling, for a bulk export nobody attributes per-IP. Measured at
    2.1 s per log parse, and `port_monitor` carries 2345 distinct IPs.

    `_build_profile_from_data` reuses the already-loaded events and only tops up
    AbuseIPDB for IPs `_is_noisy_ip` considers worth a credit, so the export now
    reads the enrichment cache for everything else.
    """
    by_ip = build_correlation_index(hours=hours, persist=False)
    hp_raw_by_ip = _load_honeypot_raw_events_by_ip(hours=hours)
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "ip", "events_count", "sources", "threat_level", "multi_vector",
        "country", "city", "asn", "isp", "abuse_score", "abuse_total_reports",
        "abuse_usage_type", "abuse_domain", "blocklist_hits",
        "is_hosting", "is_proxy", "is_vpn", "is_tor",
        "shodan_ports", "shodan_hostnames", "shodan_tags", "shodan_vulns",
        "shodan_org", "shodan_os", "shodan_last_update",
        "mitre_techniques", "mitre_tactics", "first_seen", "last_seen",
    ])

    def _join_list(val: Any) -> str:
        if isinstance(val, list):
            return "|".join(str(x) for x in val)
        return str(val or "")

    for ip in sorted(by_ip.keys(), key=lambda x: len(by_ip[x]), reverse=True):
        prof = _build_profile_from_data(ip, by_ip[ip], hp_raw_by_ip.get(ip, []))
        enc = prof["enrichment"]
        timeline = prof["timeline"]
        first = timeline[-1]["ts"] if timeline else ""
        last = timeline[0]["ts"] if timeline else ""
        writer.writerow([
            ip,
            prof["event_count_7d"],
            "|".join(prof["sources"].keys()),
            prof["threat_level"],
            prof["multi_vector"],
            enc.get("country", ""),
            enc.get("city", ""),
            enc.get("asn", ""),
            enc.get("isp", ""),
            enc.get("abuse_score", ""),
            enc.get("abuse_total_reports", ""),
            enc.get("abuse_usage_type", ""),
            enc.get("abuse_domain", ""),
            enc.get("blocklist_hits", 0),
            enc.get("is_hosting", False),
            enc.get("is_proxy", False),
            enc.get("is_vpn", False),
            enc.get("is_tor", False),
            _join_list(enc.get("shodan_ports")),
            _join_list(enc.get("shodan_hostnames")),
            _join_list(enc.get("shodan_tags")),
            _join_list(enc.get("shodan_vulns")),
            enc.get("shodan_org", ""),
            enc.get("shodan_os", ""),
            enc.get("shodan_last_update", ""),
            "|".join(prof["mitre_techniques"]),
            "|".join(prof["mitre_tactics"]),
            first,
            last,
        ])

    return output.getvalue()
