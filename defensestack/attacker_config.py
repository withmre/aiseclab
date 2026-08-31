"""Safe read/write layer for the R&D attacker configuration (`rd_config.json`).

The background attacker daemon (`scripts/run_background_rd.py`) reads this file
and hot-reloads it on change; the ETL worker only reads it. This module is the
single writer used by the dashboard, so every write goes through a strict
allowlist with type + range clamping. The UI can never inject an arbitrary key,
an unknown provider, or an out-of-range value that could destabilise the daemon.

Kept intentionally free of the heavy `run_background_rd` import graph (agent,
analyzer, DB) so the web app can use it cheaply.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any

from loguru import logger

from project_paths import DATA_DIR

RD_CONFIG_PATH = DATA_DIR / "rd_config.json"

# Serialises the read-modify-write cycle. The single uvicorn worker still runs
# these writes on separate threads (asyncio.to_thread), so a lock is required to
# avoid lost updates; the daemon/ETL only read, so no cross-process lock.
_WRITE_LOCK = threading.Lock()

# Must stay in sync with api_manager._load_key / run_background_rd._PROVIDER_KEY_ENV.
PROVIDER_KEY_ENV: dict[str, tuple[str, ...]] = {
    "openrouter": ("OPENROUTER_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "gemini": ("GEMINI_API_KEY",),
    "together": ("TOGETHER_API_KEY",),
    "kimi": ("KIMI_API_KEY", "MOONSHOT_API_KEY"),
}
KNOWN_PROVIDERS: tuple[str, ...] = tuple(PROVIDER_KEY_ENV.keys())

_TARGET_RE = re.compile(r"^[A-Za-z0-9._:-]{1,255}$")
_MODEL_RE = re.compile(r"^[A-Za-z0-9._/:-]{1,128}$")
_IPV4_8080_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}:8080$")

# Display-only defaults so the form is never blank for a key the file omits.
# Persisted values always win over these; providers come only from the file.
_FORM_DEFAULTS: dict[str, Any] = {
    "paused": False,
    "dry_run": False,
    "cooldown_seconds": 300,
    "daily_run_limit": 100,
    "max_budget_usd": 5.0,
    "max_iter_per_run": 100,
    "auto_extract_ioc": True,
    "auto_ingest_and_correlate": True,
    "auto_calibrate_after_runs": 10,
    "provider_cooldown_hours": 2.0,
    "correlation_slack_seconds": 900,
    "temperature": None,
    "max_tokens": None,
    "target": "honeypot-wordpress:8080",
}

# Numeric bounds: (kind, lo, hi). Values are coerced then clamped, never rejected
# for being out of range (a clamp is friendlier than a silent no-op).
_NUMERIC_BOUNDS: dict[str, tuple[str, float, float]] = {
    "max_iter_per_run": ("int", 1, 500),
    "cooldown_seconds": ("int", 30, 86400),
    "daily_run_limit": ("int", 0, 1000),
    "max_budget_usd": ("float", 0.0, 1000.0),
    "provider_cooldown_hours": ("float", 0.0, 8760.0),
    "correlation_slack_seconds": ("int", 0, 86400),
    "auto_calibrate_after_runs": ("int", 0, 1000),
    "temperature": ("float", 0.0, 2.0),
    "max_tokens": ("int", 256, 8192),
}
_BOOL_KEYS = {"auto_extract_ioc", "auto_ingest_and_correlate", "dry_run", "paused"}


def provider_key_present(name: str) -> bool:
    """True when at least one env var supplying this provider's key is set."""
    return any(os.getenv(env, "").strip() for env in PROVIDER_KEY_ENV.get(name, ()))


def _read_raw() -> dict[str, Any]:
    """Return the config exactly as persisted on disk (empty dict if absent)."""
    if not RD_CONFIG_PATH.exists():
        return {}
    try:
        with RD_CONFIG_PATH.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning(f"[attacker_config] unreadable rd_config.json: {exc}")
        return {}


def read_config() -> dict[str, Any]:
    """Return the persisted config with display defaults filled in for the form."""
    raw = _read_raw()
    merged = {**_FORM_DEFAULTS, **raw}
    return merged


def _atomic_write(cfg: dict[str, Any]) -> None:
    """Write the config atomically (tmp + replace) so a reader never sees half."""
    tmp = RD_CONFIG_PATH.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=4, ensure_ascii=False)
    tmp.replace(RD_CONFIG_PATH)


def _as_bool(value: Any) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "1", "yes", "on"):
            return True
        if low in ("false", "0", "no", "off"):
            return False
    return None


def _clamp_numeric(kind: str, lo: float, hi: float, value: Any) -> tuple[float | int, bool] | None:
    """Coerce and clamp. Returns (value, was_clamped) or None when uncoercible."""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return None
    if num != num:  # NaN
        return None
    clamped = max(lo, min(hi, num))
    was_clamped = clamped != num
    if kind == "int":
        return int(round(clamped)), was_clamped
    return clamped, was_clamped


def _valid_providers(value: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate a full providers list. Returns (clean_list, reject_reasons)."""
    rejects: list[str] = []
    if not isinstance(value, list):
        return [], ["providers must be a list"]
    clean: dict[str, dict[str, Any]] = {}
    for idx, item in enumerate(value):
        if not isinstance(item, dict):
            rejects.append(f"providers[{idx}] is not an object")
            continue
        name = str(item.get("name", "")).strip().lower()
        if name not in KNOWN_PROVIDERS:
            rejects.append(f"providers[{idx}] unknown provider {name!r}")
            continue
        models_in = item.get("models", [])
        models = [
            m.strip()
            for m in models_in
            if isinstance(m, str) and m.strip() and _MODEL_RE.match(m.strip())
        ]
        if not models or len(models) > 32:
            rejects.append(f"provider {name!r} has no valid models (or too many)")
            continue
        weight = _clamp_numeric("int", 0, 100, item.get("weight", 1))
        cin = _clamp_numeric("float", 0.0, 100.0, item.get("cost_per_1k_input", 0.0))
        cout = _clamp_numeric("float", 0.0, 100.0, item.get("cost_per_1k_output", 0.0))
        entry: dict[str, Any] = {
            "name": name,
            "models": models,
            "weight": weight[0] if weight else 1,
            "cost_per_1k_input": cin[0] if cin else 0.0,
            "cost_per_1k_output": cout[0] if cout else 0.0,
        }
        cap = item.get("max_daily_cost_usd")
        if cap is not None:
            cap_v = _clamp_numeric("float", 0.0, 1000.0, cap)
            if cap_v:
                entry["max_daily_cost_usd"] = cap_v[0]
        clean[name] = entry  # dedupe by name, last wins
    return list(clean.values()), rejects


def _validate_patch(patch: dict[str, Any]) -> tuple[dict[str, Any], list[dict[str, str]], list[str]]:
    """Split a patch into (applied, rejected, warnings) against the allowlist."""
    applied: dict[str, Any] = {}
    rejected: list[dict[str, str]] = []
    warnings: list[str] = []

    for key, value in patch.items():
        if key == "target":
            text = str(value).strip()
            if _TARGET_RE.match(text):
                applied["target"] = text
                if _IPV4_8080_RE.match(text):
                    warnings.append(
                        "target uses an IPv4 host on port 8080; the daemon rewrites "
                        "that to the internal honeypot alias. Use port 80 or a "
                        "hostname to reach an external entry point."
                    )
            else:
                rejected.append({"key": key, "reason": "invalid target format"})
        elif key in _BOOL_KEYS:
            coerced = _as_bool(value)
            if coerced is None:
                rejected.append({"key": key, "reason": "not a boolean"})
            else:
                applied[key] = coerced
        elif key in _NUMERIC_BOUNDS:
            kind, lo, hi = _NUMERIC_BOUNDS[key]
            result = _clamp_numeric(kind, lo, hi, value)
            if result is None:
                rejected.append({"key": key, "reason": "not a number"})
            else:
                applied[key] = result[0]
                if result[1]:
                    warnings.append(f"{key} clamped to [{lo}, {hi}]")
        elif key == "providers":
            clean, prov_rejects = _valid_providers(value)
            for reason in prov_rejects:
                rejected.append({"key": "providers", "reason": reason})
            if clean:
                applied["providers"] = clean
            else:
                rejected.append({"key": "providers", "reason": "no valid providers, keeping current"})
        else:
            rejected.append({"key": key, "reason": "unknown key (not writable)"})

    return applied, rejected, warnings


def write_config(patch: dict[str, Any]) -> dict[str, Any]:
    """Validate a patch and merge it into the persisted config atomically.

    Returns {config, applied, rejected, warnings}. Unknown keys, unknown
    providers, and uncoercible values are dropped and reported; numerics are
    clamped to safe ranges.
    """
    if not isinstance(patch, dict):
        raise TypeError("patch must be an object")
    applied, rejected, warnings = _validate_patch(patch)
    with _WRITE_LOCK:
        current = _read_raw()
        merged = {**current, **applied}
        _atomic_write(merged)
    if applied:
        logger.info(f"[attacker_config] applied {sorted(applied)}")
    if rejected:
        logger.info(f"[attacker_config] rejected {[r['key'] for r in rejected]}")
    return {
        "config": merged,
        "applied": sorted(applied.keys()),
        "rejected": rejected,
        "warnings": warnings,
    }


def set_paused(paused: bool) -> dict[str, Any]:
    """Pause or resume the attacker daemon by flipping the `paused` flag."""
    return write_config({"paused": bool(paused)})


def set_dry_run(dry_run: bool) -> dict[str, Any]:
    """Toggle dry-run mode (no real tool exec / no LLM analysis)."""
    return write_config({"dry_run": bool(dry_run)})
