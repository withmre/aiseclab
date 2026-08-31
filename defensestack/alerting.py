"""
alerting.py: shared Discord/Slack webhook helper with cooldown dedup.

Extracted from app.py so the watchdog daemon (and any future module) can
emit alerts without circular imports. Supports severity-aware webhook routing:
`*_CRITICAL` can point to a dedicated high-signal room while `*_WARNING` /
`*_INFO` or the legacy default webhook carry the L1 noise floor.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
import urllib.error as _urllib_err
import urllib.request as _urllib_req

logger = logging.getLogger(__name__)

_ALERT_SENT_CACHE: dict[str, float] = {}
_ALERT_COOLDOWN_SECONDS = 3600  # default cooldown, used for warning / critical
_ALERT_CACHE_MAX = 500          # hard cap to prevent unbounded growth

# Per-severity cooldown override. `info` is mostly "you forgot to do X"
# nudges (no agent run in 24h, etc.); once per day is plenty. Keeping
# warning/critical at 1h so a stuck condition is visible across shifts.
_COOLDOWN_BY_SEVERITY = {
    "info": 24 * 3600,
    "warning": 3600,
    "critical": 3600,
}

# A source IP address is personal data under the GDPR, and alerts leave the host
# for a third-party webhook (Discord/Slack). No address may travel in an alert
# body, so it is masked here at the single send chokepoint and no caller can
# bypass it. The operator resolves the address in the SIEM, which stays on the
# host behind the VPN. This is removal, not the reversible RFC 5737
# pseudonymisation the redaction module applies to the published corpus.
_IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_IPV6_RE = re.compile(r"\b[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){4,7}\b|::(?:[0-9A-Fa-f]{1,4}:?){1,7}")


def _scrub_pii(message: str) -> str:
    """Mask IPv4 and IPv6 addresses in an outbound alert message."""
    message = _IPV4_RE.sub("[ip]", message)
    message = _IPV6_RE.sub("[ip]", message)
    return message

# Discord caps content at 2000 chars and rejects payloads above that with
# HTTP 400. Slack tolerates more but truncating uniformly keeps the format
# predictable. The 1900 leaves headroom for the SIEM prefix + emoji.
_MAX_CONTENT_CHARS = 1900

_SEVERITY_ENV_SUFFIXES = {
    "critical": "CRITICAL",
    "warning": "WARNING",
    "info": "INFO",
}


def _alert_cache_gc(now: float) -> None:
    """Evict entries older than 24h. Runs at most once per send_alert call."""
    if len(_ALERT_SENT_CACHE) < _ALERT_CACHE_MAX:
        return
    cutoff = now - 86400
    stale = [k for k, ts in _ALERT_SENT_CACHE.items() if ts < cutoff]
    for k in stale:
        _ALERT_SENT_CACHE.pop(k, None)
    if len(_ALERT_SENT_CACHE) >= _ALERT_CACHE_MAX:
        for k, _ in sorted(_ALERT_SENT_CACHE.items(), key=lambda kv: kv[1])[
            : len(_ALERT_SENT_CACHE) - _ALERT_CACHE_MAX + 50
        ]:
            _ALERT_SENT_CACHE.pop(k, None)


def send_ai_attacker_alert(
    ip: str,
    ai_score: int,
    primary_oat: str = "",
    primary_oat_label: str = "",
    model: str = "",
    top_signals: list[str] | None = None,
    severity: str = "warning",
) -> bool:
    """Specialised alert for "new AI attacker confirmed".

    Called by the SIEM whenever an IP crosses the AI score threshold for
    the first time (or escalates a category). Carries the OWASP OAT
    classification + model self-disclosure inline. The source address is not
    in the body: it is personal data and the webhook is a third party, so the
    operator resolves it in the SIEM. Dedup is by IP+OAT (1h cooldown), so the
    same attacker only pings once per category per hour.
    """
    parts: list[str] = [f"**New AI attacker** — score {ai_score}/100"]
    if primary_oat:
        label = f" · {primary_oat_label}" if primary_oat_label else ""
        parts.append(f"OWASP: `{primary_oat}`{label}")
    if model:
        parts.append(f"Self-disclosed model: `{model}`")
    if top_signals:
        parts.append("Top signals: " + ", ".join(f"`{s}`" for s in top_signals[:6]))
    message = "\n".join(parts)
    key = f"ai_attacker:{ip}:{primary_oat or 'none'}"
    return send_alert(message, key=key, severity=severity)


def resolve_webhook_url(severity: str = "warning") -> str:
    """Return the webhook URL configured for a given severity.

    Resolution order keeps backward compatibility:
      1. Severity-specific Discord webhook
      2. Legacy/default Discord webhook
      3. Severity-specific Slack webhook
      4. Legacy/default Slack webhook

    This lets production route critical alerts to a separate Discord room
    while preserving the single-webhook setup when only DISCORD_WEBHOOK_URL
    exists.
    """
    suffix = _SEVERITY_ENV_SUFFIXES.get((severity or "warning").lower())
    candidates: list[str] = []
    if suffix:
        candidates.extend(
            [
                f"DISCORD_WEBHOOK_URL_{suffix}",
                "DISCORD_WEBHOOK_URL",
                f"SLACK_WEBHOOK_URL_{suffix}",
                "SLACK_WEBHOOK_URL",
            ]
        )
    else:
        candidates.extend(
            [
                "DISCORD_WEBHOOK_URL",
                "SLACK_WEBHOOK_URL",
            ]
        )

    for env_name in candidates:
        value = (os.getenv(env_name) or "").strip()
        if value:
            return value
    return ""


def has_configured_webhook(severity: str = "warning") -> bool:
    return bool(resolve_webhook_url(severity))


def send_alert(message: str, key: str = "default", severity: str = "warning") -> bool:
    """POST a JSON alert to Discord / Slack. Cooldown of 1h per key.

    severity: 'info' | 'warning' | 'critical', emoji prefix only, doesn't
    affect dedup. Returns True when actually sent (not cooled down + webhook
    set + HTTP succeeded).
    """
    now = time.time()
    _alert_cache_gc(now)
    cooldown = _COOLDOWN_BY_SEVERITY.get(severity, _ALERT_COOLDOWN_SECONDS)
    if now - _ALERT_SENT_CACHE.get(key, 0) < cooldown:
        return False

    webhook_url = resolve_webhook_url(severity)
    if not webhook_url:
        return False

    icon = {"info": "ℹ️", "warning": "⚠️", "critical": "🚨"}.get(severity, "⚠️")
    # Strip source IPs before the body leaves the host for a third-party webhook.
    message = _scrub_pii(message)
    # Truncate before assembly so the prefix is preserved even on overflow.
    if len(message) > _MAX_CONTENT_CHARS:
        message = message[: _MAX_CONTENT_CHARS - 3] + "..."
    is_slack = "hooks.slack.com" in webhook_url
    # json.dumps handles all the necessary escaping (newlines, backslashes,
    # control chars, unicode), no manual string mangling.
    if is_slack:
        body = json.dumps({"text": f"{icon} *AISecLab SIEM*\n{message}"}).encode()
    else:
        body = json.dumps({"content": f"{icon} **AISecLab SIEM**\n{message}"}).encode()

    try:
        req = _urllib_req.Request(
            webhook_url,
            data=body,
            # Discord rejects requests with the default Python-urllib UA
            # (HTTP 403). Set an explicit one; Slack tolerates either way.
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Webhook-Client/1.0",
            },
            method="POST",
        )
        with _urllib_req.urlopen(req, timeout=5):
            pass
        _ALERT_SENT_CACHE[key] = now
        return True
    except _urllib_err.URLError as exc:
        logger.warning(f"Alert webhook delivery failed for key={key}: {exc}")
    except Exception as exc:  # never let alerting break the SIEM
        logger.warning(f"Alert helper crashed for key={key}: {exc}")
    return False


def reset_alert_cache(key: str | None = None) -> None:
    """Clear cooldown for a single key (or all). Useful for tests / manual trigger."""
    if key is None:
        _ALERT_SENT_CACHE.clear()
    else:
        _ALERT_SENT_CACHE.pop(key, None)


def alert_cache_snapshot() -> dict[str, float]:
    """Returns a copy of the cooldown cache for introspection."""
    return dict(_ALERT_SENT_CACHE)
