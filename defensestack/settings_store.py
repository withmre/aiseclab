"""Safe read/write layer for the operator-editable settings persisted in `.env`.

The dashboard Settings page is the only writer. Every write goes through a
strict allowlist: unknown keys are rejected, secrets are never echoed back to
the browser (only presence plus a short masked hint), numerics are clamped, and
the `.env` file is updated line by line so unmanaged keys, comments and blank
lines survive untouched.

Secrets already live in `.env` on the VPS: that file is the sanctioned store,
gitignored and never committed, and the codebase reads it through `os.getenv`
without hard-coding anything. This module edits that same file. It does not
introduce a new secrets store, and it never reveals a stored secret's value.

Kept free of the heavy import graph (agent, analyzer, DB) so the web app can use
it cheaply. The `.env` path is `PROJECT_ROOT/.env`, overridable with
`AISEC_ENV_FILE` so the test suite never touches the real file.
"""
from __future__ import annotations

import os
import re
import threading
from pathlib import Path
from typing import Any

from loguru import logger

from project_paths import PROJECT_ROOT

# A field descriptor: how the UI renders it, how a write is validated, and
# whether a change lands live or needs a service restart to take effect.
#   kind: "secret" | "int" | "enum" | "host"
#   restart: True when the value is read once at import time (module constant),
#            so a live os.environ update alone will not change behaviour.
_SECRET_MAX = 512
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]{0,255}$")


def _f(key, label, kind, group, help="", *, choices=None, lo=None, hi=None, restart=False):
    return {
        "key": key,
        "label": label,
        "kind": kind,
        "group": group,
        "help": help,
        "choices": choices,
        "lo": lo,
        "hi": hi,
        "restart": restart,
    }


# Ordered schema. Sections are derived from `group`. Anything not listed here is
# not writable from the UI: DS_SECRET_KEY, DS_ADMIN_HASH, HONEYPOT_SESSION_SECRET
# and the LAB_TARGET_* / trusted-proxy infra keys are deliberately excluded, so
# a stray patch touching them is rejected rather than locking the operator out
# or breaking source attribution.
SCHEMA: tuple[dict[str, Any], ...] = (
    # ── AI provider API keys ──
    _f("OPENROUTER_API_KEY", "OpenRouter", "secret", "providers"),
    _f("GROQ_API_KEY", "Groq", "secret", "providers"),
    _f("DEEPSEEK_API_KEY", "DeepSeek", "secret", "providers"),
    _f("GEMINI_API_KEY", "Gemini", "secret", "providers"),
    _f("TOGETHER_API_KEY", "Together", "secret", "providers"),
    _f("KIMI_API_KEY", "Kimi / Moonshot", "secret", "providers",
       "Accepts the Kimi key. MOONSHOT_API_KEY is a recognised alias."),
    # ── Alerting webhooks ──
    _f("DISCORD_WEBHOOK_URL", "Discord webhook", "secret", "alerting",
       "Default room. Used for every severity unless a split URL is set below."),
    _f("DISCORD_WEBHOOK_URL_CRITICAL", "Discord · critical room", "secret", "alerting"),
    _f("DISCORD_WEBHOOK_URL_WARNING", "Discord · warning room", "secret", "alerting"),
    _f("DISCORD_WEBHOOK_URL_INFO", "Discord · info room", "secret", "alerting"),
    _f("SLACK_WEBHOOK_URL", "Slack webhook", "secret", "alerting"),
    # ── External CTI enrichment ──
    _f("ABUSEIPDB_KEY", "AbuseIPDB key", "secret", "cti"),
    _f("ABUSEIPDB_DAILY_LIMIT", "AbuseIPDB daily cap", "int", "cti",
       "Free tier is 1000 checks/day.", lo=0, hi=100000, restart=True),
    _f("SHODAN_API_KEY", "Shodan key", "secret", "cti"),
    _f("SHODAN_DAILY_LIMIT", "Shodan daily cap", "int", "cti", lo=0, hi=10000, restart=True),
    _f("SHODAN_MONTHLY_LIMIT", "Shodan monthly cap", "int", "cti", lo=0, hi=100000, restart=True),
    _f("HF_TOKEN", "HuggingFace token", "secret", "cti",
       "Optional. Silences rate-limit warnings when downloading the embedding model."),
    # ── Detection thresholds and runtime ──
    _f("AISEC_BLOCK_THRESHOLD", "Block threshold", "int", "detection",
       "AI score at or above which the pipeline blocks. Restart to apply.",
       lo=0, hi=100, restart=True),
    _f("AISEC_TARPIT_THRESHOLD", "Tarpit threshold", "int", "detection",
       lo=0, hi=100, restart=True),
    _f("AISEC_TAG_THRESHOLD", "Tag threshold", "int", "detection", lo=0, hi=100, restart=True),
    _f("SOC_AGENT_ENABLED", "SOC agent", "enum", "detection",
       "auto enables when a Kimi/Groq key is present. Restart to apply.",
       choices=("auto", "1", "0"), restart=True),
    _f("LOG_LEVEL", "Log level", "enum", "detection",
       choices=("DEBUG", "INFO", "WARNING", "ERROR"), restart=True),
)

_BY_KEY: dict[str, dict[str, Any]] = {f["key"]: f for f in SCHEMA}
# MOONSHOT_API_KEY shares KIMI's slot: writing KIMI_API_KEY also clears the
# stale alias so the two never disagree about which key is live.
_KIMI_ALIAS = "MOONSHOT_API_KEY"

_GROUP_TITLES = {
    "providers": "AI Provider Keys",
    "alerting": "Alerting Webhooks",
    "cti": "Threat Intelligence",
    "detection": "Detection & Runtime",
}
_GROUP_ORDER = ("alerting", "providers", "detection", "cti")


def _env_path() -> Path:
    override = os.getenv("AISEC_ENV_FILE", "").strip()
    return Path(override) if override else (PROJECT_ROOT / ".env")


def _read_raw_env() -> dict[str, str]:
    """Parse `.env` into a dict. Best effort: unreadable file yields {}."""
    path = _env_path()
    if not path.exists():
        return {}
    out: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or "=" not in stripped:
                continue
            key, _, value = stripped.partition("=")
            key = key.strip()
            value = value.strip().strip("'\"")
            if key:
                out[key] = value
    except OSError as exc:
        logger.warning(f"[settings_store] unreadable .env: {exc}")
    return out


def _mask(value: str) -> str:
    """A short, non-reversible hint that a secret is set (never its value)."""
    value = value.strip()
    if not value:
        return ""
    if len(value) <= 8:
        return "•" * len(value)
    return value[:2] + "…" + value[-4:]


def _effective(key: str, file_env: dict[str, str]) -> str:
    """Live value: the running process env wins over the file (they can differ
    between a write and the next restart), falling back to the file."""
    return (os.getenv(key) or file_env.get(key, "") or "").strip()


def read_settings() -> dict[str, Any]:
    """Return the schema hydrated with current state, grouped into sections.

    Secrets carry only `{set, hint}` and never their raw value.
    """
    file_env = _read_raw_env()
    sections: dict[str, dict[str, Any]] = {}
    for field in SCHEMA:
        key = field["key"]
        value = _effective(key, file_env)
        entry = {
            "key": key,
            "label": field["label"],
            "kind": field["kind"],
            "help": field["help"],
            "choices": field["choices"],
            "restart": field["restart"],
        }
        if field["kind"] == "secret":
            entry["set"] = bool(value)
            entry["hint"] = _mask(value)
        else:
            entry["value"] = value
            entry["lo"] = field["lo"]
            entry["hi"] = field["hi"]
        section = sections.setdefault(field["group"], {
            "id": field["group"],
            "title": _GROUP_TITLES.get(field["group"], field["group"]),
            "fields": [],
        })
        section["fields"].append(entry)
    ordered = [sections[g] for g in _GROUP_ORDER if g in sections]
    return {"sections": ordered}


def _validate(key: str, value: Any) -> tuple[str | None, str | None]:
    """Return (clean_value, reject_reason). Exactly one is non-None."""
    field = _BY_KEY.get(key)
    if field is None:
        return None, "unknown key (not writable)"
    text = str(value)
    if "\n" in text or "\r" in text:
        return None, "value must be a single line"
    text = text.strip()
    kind = field["kind"]
    if kind == "secret":
        if len(text) > _SECRET_MAX:
            return None, f"too long (max {_SECRET_MAX})"
        return text, None
    if kind == "int":
        try:
            num = int(round(float(text)))
        except (TypeError, ValueError):
            return None, "not an integer"
        num = max(int(field["lo"]), min(int(field["hi"]), num))
        return str(num), None
    if kind == "enum":
        if text not in (field["choices"] or ()):
            return None, f"must be one of {', '.join(field['choices'] or ())}"
        return text, None
    if kind == "host":
        if text and not _HOST_RE.match(text):
            return None, "invalid host"
        return text, None
    return None, "unhandled field kind"


# Serializes the read -> merge -> replace below. write_settings runs under
# asyncio.to_thread, so two concurrent Settings POSTs land on two pool threads;
# without this each reads the same .env, merges its own patch onto the original,
# and the last replace() silently drops the other patch. A process-level Lock is
# enough (the SIEM runs a single uvicorn worker) and stays portable, unlike an
# fcntl lock on a POSIX-only path.
_ENV_WRITE_LOCK = threading.Lock()


def _write_env_file(sets: dict[str, str], clears: set[str]) -> None:
    """Update `.env` in place: replace matching lines, drop cleared keys, append
    new keys under a managed banner. Comments and unmanaged lines are preserved.
    Atomic via a temp file in the same directory, serialized by _ENV_WRITE_LOCK."""
    path = _env_path()
    with _ENV_WRITE_LOCK:
        existing = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
        seen: set[str] = set()
        out: list[str] = []
        for line in existing:
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key = stripped.partition("=")[0].strip()
                if key in clears:
                    seen.add(key)
                    continue
                if key in sets:
                    out.append(f"{key}={sets[key]}")
                    seen.add(key)
                    continue
            out.append(line)
        new_keys = [k for k in sets if k not in seen]
        if new_keys:
            if out and out[-1].strip():
                out.append("")
            out.append("# Managed by the Settings page")
            out.extend(f"{k}={sets[k]}" for k in new_keys)
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.parent / (path.name + ".tmp")
        tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
        # replace() adopts the tmp file's mode, so tighten it to 0600 first: the
        # file carries DS_SECRET_KEY (Starlette signs session cookies with it),
        # DS_ADMIN_HASH and provider keys, and a umask-002 create would otherwise
        # leave the merged .env world-readable. No-op-safe on Windows.
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        tmp.replace(path)


def write_settings(patch: dict[str, Any]) -> dict[str, Any]:
    """Validate and persist a settings patch.

    `patch` maps allowlisted keys to new values. An optional `patch["clear"]`
    list names secret keys to unset. Secrets absent from the patch are left
    unchanged (the UI only sends a secret the operator actually typed), so a
    blank field never wipes a stored key.

    Applies to `.env` and to the running process env. Returns
    {applied, cleared, rejected, warnings, restart_required}. Never logs a value.
    """
    if not isinstance(patch, dict):
        raise TypeError("patch must be an object")

    clears: set[str] = set()
    raw_clear = patch.get("clear")
    if isinstance(raw_clear, list):
        for k in raw_clear:
            if isinstance(k, str) and k in _BY_KEY:
                clears.add(k)

    sets: dict[str, str] = {}
    rejected: list[dict[str, str]] = []
    restart_required: list[str] = []

    for key, value in patch.items():
        if key == "clear":
            continue
        if key in clears:
            continue  # clear takes precedence over an empty set
        clean, reason = _validate(key, value)
        if reason is not None:
            rejected.append({"key": key, "reason": reason})
            continue
        # A secret sent empty means "leave unchanged"; use clear[] to unset.
        if _BY_KEY[key]["kind"] == "secret" and clean == "":
            continue
        sets[key] = clean
        if _BY_KEY[key]["restart"]:
            restart_required.append(key)

    # Keep the Kimi alias consistent with the primary key.
    if "KIMI_API_KEY" in sets:
        sets[_KIMI_ALIAS] = sets["KIMI_API_KEY"]
    if "KIMI_API_KEY" in clears:
        clears.add(_KIMI_ALIAS)

    if sets or clears:
        try:
            _write_env_file(sets, clears)
        except OSError as exc:
            logger.warning(f"[settings_store] .env write failed: {exc}")
            return {
                "applied": [], "cleared": [], "rejected": rejected,
                "warnings": [f"could not write .env: {exc}"], "restart_required": [],
            }
        # Reflect the change in the running process so dynamically-read values
        # (provider keys, webhooks) take effect without a restart.
        for k, v in sets.items():
            os.environ[k] = v
        for k in clears:
            os.environ.pop(k, None)

    applied = sorted(k for k in sets if k != _KIMI_ALIAS)
    cleared = sorted(k for k in clears if k != _KIMI_ALIAS)
    if applied:
        logger.info(f"[settings_store] applied {applied}")
    if cleared:
        logger.info(f"[settings_store] cleared {cleared}")
    if rejected:
        logger.info(f"[settings_store] rejected {[r['key'] for r in rejected]}")

    warnings: list[str] = []
    restart_required = sorted(set(restart_required))
    if restart_required:
        warnings.append(
            "Saved. These take effect after the next service restart: "
            + ", ".join(restart_required) + "."
        )
    return {
        "applied": applied,
        "cleared": cleared,
        "rejected": rejected,
        "warnings": warnings,
        "restart_required": restart_required,
    }
