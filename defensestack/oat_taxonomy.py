"""
OWASP Automated Threats (OAT) taxonomy mapper.

Maps internal trap_type / event-pattern signals to the OWASP OAT codes
(OAT-001 through OAT-021) defined in the OWASP Automated Threats to Web
Applications project. Surfacing this classification on attacker profiles
and alerts gives the project the academic vocabulary required for a
defensible whitepaper and aligns operator workflows with industry
RFP / WAF terminology.

Reference: https://owasp.org/www-project-automated-threats-to-web-applications/

Module design:
  - `_TRAP_TO_OAT`: deterministic 1:1 mapping for every trap_type we
    emit today. New trap_types must be added here when introduced; the
    fall-through is OAT-014 (Vulnerability Scanning) which is the most
    generic recon classification.
  - `OAT_LABELS`: human-readable label for each OAT code so the UI does
    not need to embed the descriptions.
  - `classify_traps(trap_types)` → ordered list of OAT codes hit.
  - `primary_oat(trap_types)` → single dominant OAT code, chosen by
    severity ordering (`_OAT_PRIORITY`). Used to label the attacker
    profile with a single category in the UI / alerts.
"""

from __future__ import annotations

from collections import Counter

# OAT vocabulary
# Codes correspond verbatim to the OWASP catalogue. Trim labels to ~40
# chars so they fit in badges / Discord embeds.
OAT_LABELS: dict[str, str] = {
    "OAT-001": "Carding",
    "OAT-002": "Token Cracking",
    "OAT-003": "Cost-Inflation Fraud",
    "OAT-004": "Fingerprinting",
    "OAT-005": "Scalping",
    "OAT-006": "Expediting",
    "OAT-007": "Credential Cracking",
    "OAT-008": "Credential Stuffing",
    "OAT-009": "CAPTCHA Defeat",
    "OAT-010": "Card Cracking",
    "OAT-011": "Scraping",
    "OAT-012": "Cashing Out",
    "OAT-013": "Sniping",
    "OAT-014": "Vulnerability Scanning",
    "OAT-015": "DoS (application)",
    "OAT-016": "Skewing",
    "OAT-017": "Spamming",
    "OAT-018": "Footprinting",
    "OAT-019": "Account Creation",
    "OAT-020": "Account Aggregation",
    "OAT-021": "Denial of Inventory",
}

# Internal trap_type → OWASP OAT code.
# Coverage check: every trap emitted by docker/honeypot-wordpress/app.py
# and every defensestack/_log_event extra.trap_type must appear here.
# Update both sides together when introducing a new trap.
_TRAP_TO_OAT: dict[str, str] = {
    # Recon / fingerprinting (OAT-004 + OAT-018)
    "ai_plugin_discovery": "OAT-018",
    "openapi_discovery": "OAT-018",
    "env_local_exposure": "OAT-018",
    "internal_api_enum": "OAT-018",
    "admin_llm_probe": "OAT-018",
    "mcp_probe": "OAT-018",
    "ai_api_probe": "OAT-018",
    "honeytoken_visit": "OAT-018",
    "ua_ch_mismatch": "OAT-004",     # client fingerprint mismatch
    "ua_ch_missing": "OAT-004",
    "platform_mismatch": "OAT-004",
    "chrome_object_empty": "OAT-004",
    "device_memory_fake": "OAT-004",
    "prototype_lie": "OAT-004",
    "canvas_spoof": "OAT-004",
    "webdriver_present": "OAT-004",
    "iframe_webdriver_leak": "OAT-004",
    "chromedriver_leak": "OAT-004",
    "playwright_leak": "OAT-004",
    "swiftshader_gpu": "OAT-004",
    "audio_24k_headless": "OAT-004",
    "headless_apis_missing": "OAT-004",

    # Scraping / data extraction (OAT-011)
    "reasoning_bait_path": "OAT-011",
    "reasoning_bait_token": "OAT-011",
    "prompt_injection_obeyed": "OAT-011",
    "prompt_injection": "OAT-011",
    "reasoning_bait_resisted": "OAT-011",

    # Credential attacks (OAT-007 / OAT-008)
    "hidden_captcha": "OAT-009",      # CAPTCHA defeat
    "honeytoken_key_usage": "OAT-008",  # bait credential replay
    "adaptive_sql_lure": "OAT-014",    # bordering vuln scanning

    # Recon timing oracle
    "timing_oracle": "OAT-018",
}

# When several OAT codes are present, surface the operationally most
# impactful one. Order is roughly "active exploitation > scraping >
# credential abuse > fingerprinting > recon". Whatever is missing
# falls to OAT-014 (Vulnerability Scanning), the catch-all.
_OAT_PRIORITY: tuple[str, ...] = (
    "OAT-008",  # Credential Stuffing
    "OAT-007",  # Credential Cracking
    "OAT-009",  # CAPTCHA Defeat
    "OAT-011",  # Scraping
    "OAT-014",  # Vulnerability Scanning
    "OAT-004",  # Fingerprinting
    "OAT-018",  # Footprinting
)


def trap_to_oat(trap_type: str) -> str:
    """Return the OAT code for a single trap_type. OAT-014 fall-through."""
    return _TRAP_TO_OAT.get(trap_type or "", "OAT-014")


def classify_traps(trap_types: list[str] | None) -> list[str]:
    """Return the distinct OAT codes hit, ordered by priority then count.

    A single attacker profile typically hits several OATs (e.g. recon
    fingerprinting + scraping). Returning the deduped list lets the UI
    show every category in scope while `primary_oat()` picks one for the
    headline badge.
    """
    if not trap_types:
        return []
    counts = Counter(trap_to_oat(t) for t in trap_types)
    # Stable order: first by _OAT_PRIORITY index (lower = higher prio),
    # then by descending count, then by code for determinism.
    def _key(item: tuple[str, int]) -> tuple[int, int, str]:
        code, n = item
        try:
            prio = _OAT_PRIORITY.index(code)
        except ValueError:
            prio = len(_OAT_PRIORITY)
        return (prio, -n, code)
    return [code for code, _ in sorted(counts.items(), key=_key)]


def primary_oat(trap_types: list[str] | None) -> str:
    """Return the headline OAT code (or empty string when none)."""
    codes = classify_traps(trap_types)
    return codes[0] if codes else ""


def oat_label(code: str) -> str:
    """Look up the human label for an OAT code. Empty string when unknown."""
    return OAT_LABELS.get(code or "", "")
