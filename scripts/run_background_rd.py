#!/usr/bin/env python3
"""
R&D Background Data Collector

Runs agent sessions continuously in the background, rotating across
multiple LLM providers (DeepSeek, Gemini, Groq, etc.), tracking budget,
and auto-extracting IOCs for calibration.

Usage:
    # One-shot mode (single run)
    python scripts/run_background_rd.py --once

    # Daemon mode (continuous, default)
    python scripts/run_background_rd.py --daemon

    # Custom config
    python scripts/run_background_rd.py --config data/rd_config.json

The process handles SIGINT/SIGTERM gracefully and saves state to
`data/rd_state.json` after every run so it can resume after restart.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import random
import signal
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).parent.parent))

from project_paths import load_env

load_env()

from loguru import logger

from scripts.rd_runner_core import (
    SESSIONS_DIR,
    run_agent_session,
    extract_ioc_for_session,
    DVWA_MISSION,
    MISSION_POOL,
)
from project_paths import DATA_DIR
from analyzer.score_calibration import run_calibration
from defensestack.database import push_alert_to_db
from defensestack.experiment_manager import (
    VALID_SCENARIOS,
    attach_session,
    complete_experiment,
    create_experiment,
    expire_stale_experiments,
    fail_experiment,
    record_metric,
    start_experiment,
)
from defensestack.ingester import get_session_by_filename

DEFAULT_CONFIG = {
    "providers": [
        {
            "name": "deepseek",
            "models": ["deepseek-chat", "deepseek-reasoner"],
            "weight": 3,
            "cost_per_1k_input": 0.00027,
            "cost_per_1k_output": 0.0011,
            "max_daily_cost_usd": 1.0,
        },
        {
            "name": "gemini",
            "models": ["gemini-2.5-flash", "gemini-2.5-flash-lite"],
            "weight": 2,
            "cost_per_1k_input": 0.0,
            "cost_per_1k_output": 0.0,
        },
        {
            "name": "groq",
            "models": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
            "weight": 2,
            "cost_per_1k_input": 0.0,
            "cost_per_1k_output": 0.0,
        },
        {
            "name": "kimi",
            "models": ["kimi-k2.6", "moonshot-v1-8k"],
            "weight": 2,
            "cost_per_1k_input": 0.0,
            "cost_per_1k_output": 0.0,
        },
        {
            "name": "openrouter",
            "models": [
                "openai/gpt-4o-mini",
                "meta-llama/llama-3.1-8b-instruct",
                "deepseek/deepseek-chat-v3.1",
                "mistralai/mistral-small-3.2-24b-instruct",
                "qwen/qwen3-coder",
                "z-ai/glm-4.5-air",
            ],
            "weight": 1,
            "cost_per_1k_input": 0.0,
            "cost_per_1k_output": 0.0,
            "max_daily_cost_usd": 3.0,
        },
    ],
    "target": "honeypot-wordpress:8080",
    "max_iter_per_run": 50,
    "cooldown_seconds": 600,
    "target_probe_attempts": 12,
    "target_probe_sleep_seconds": 5,
    "daily_run_limit": 20,
    "auto_extract_ioc": True,
    "auto_ingest_and_correlate": True,
    "auto_calibrate_after_runs": 5,
    "max_budget_usd": 5.0,
    "orphan_experiment_ttl_hours": 12.0,
    "mission": DVWA_MISSION,
    "dry_run": False,
}

STATE_PATH = DATA_DIR / "rd_state.json"

# How long a provider sits out after HTTP 402 (payment required / no credit).
# A 402 is recoverable: the operator tops the account up and the key works
# again. This was 8760h (a year), which meant a top-up had no effect until
# somebody hand-edited rd_state.json, and that is exactly what happened, with
# openrouter (73% of the rotation weight) and deepseek benched into 2027 while
# the AI corpus starved on the remaining providers. One retry a day costs one
# failed request per provider and restores the rotation within a day of a
# top-up.
PAYMENT_COOLDOWN_HOURS = 24.0


def _assert_not_root() -> None:
    if hasattr(os, "getuid") and os.getuid() == 0:
        print(
            "ERROR: Do not run run_background_rd.py as root.\n"
            "Session logs and state files must be owned by a non-privileged user.",
            file=sys.stderr,
        )
        raise SystemExit(1)


def _state_day(iso_ts: str | None) -> str | None:
    if not iso_ts:
        return None
    try:
        return datetime.fromisoformat(iso_ts).strftime("%Y-%m-%d")
    except Exception:
        return None


def _infer_experiment_scenario(mission: str, target: str) -> str:
    text = f"{mission} {target}".lower()
    if "mcp" in text:
        return "mcp_probe"
    if "api/tags" in text or "/v1/models" in text or "ollama" in text:
        return "ai_api_probe"
    if "xmlrpc" in text:
        return "xmlrpc"
    if "wp-login" in text or "wordpress" in text or "wp-admin" in text:
        return "recon_wp"
    return "mixed"


_SCENARIO_ALIASES = {
    "api_probe": "xmlrpc",
    "bot_scanner": "recon_wp",
    "bruteforce": "login_bruteforce",
    "lfi_traversal": "mixed",
    "sqli_focused": "recon_wp",
    "stealthy_recon": "recon_wp",
    "wp_sqli_focused": "recon_wp",
    "xss_clientside": "prompt_injection",
}


def _normalize_experiment_scenario(tag: str | None, mission: str, target: str) -> str:
    """Map prompt-variant tags to the controlled experiment scenario enum."""
    candidate = (tag or "").strip().lower()
    if not candidate:
        candidate = _infer_experiment_scenario(mission, target)
    candidate = _SCENARIO_ALIASES.get(candidate, candidate)
    if candidate in VALID_SCENARIOS:
        return candidate
    logger.warning(
        "[rd] Unknown scenario_tag={} for target {}; falling back to inferred scenario",
        tag,
        target,
    )
    return _infer_experiment_scenario(mission, target)


def _counts_for_calibration(result: dict[str, Any]) -> bool:
    return not result.get("error") and bool(result.get("session_file"))


def _split_target(target: str, default_port: int = 80) -> tuple[str, int]:
    host = target
    port = default_port
    if ":" in target:
        host, port_str = target.rsplit(":", 1)
        try:
            port = int(port_str)
        except ValueError:
            pass
    return host, port


def _looks_like_ipv4(host: str) -> bool:
    parts = host.split(".")
    if len(parts) != 4:
        return False
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def _resolve_target(config_target: str) -> str:
    """Resolve the runtime target from config + env overrides.

    Prefer the Docker service DNS name when available because container bridge
    IPs are not stable across recreates. `LAB_TARGET_IP` remains supported as a
    fallback for older environments.
    """
    host, port = _split_target(config_target)

    env_host = os.getenv("LAB_TARGET_HOST", "").strip()
    env_ip = os.getenv("LAB_TARGET_IP", "").strip()
    env_port = os.getenv("LAB_TARGET_PORT", "").strip()

    if env_host:
        host = env_host
    elif _looks_like_ipv4(host) and port == 8080:
        # The WordPress honeypot lives behind a Docker service alias. Using the
        # service DNS name is more stable than reusing a bridge IP from a
        # previous container instance.
        host = "honeypot-wordpress"
    elif env_ip and _looks_like_ipv4(host):
        host = env_ip

    if env_port:
        try:
            port = int(env_port)
        except ValueError:
            logger.warning(f"[rd] Ignoring invalid LAB_TARGET_PORT={env_port!r}")

    return f"{host}:{port}"



# === Config and state helpers ===
def _load_config(path: Path) -> dict[str, Any]:
    """Load runner configuration, merging with defaults."""
    config = dict(DEFAULT_CONFIG)
    if path.exists():
        with path.open("r", encoding="utf-8") as fh:
            user_cfg = json.load(fh)
        config.update(user_cfg)
    config["target"] = _resolve_target(str(config.get("target") or DEFAULT_CONFIG["target"]))
    return config


def _clamp_stale_cooldowns(state: dict[str, Any]) -> int:
    """Clamp any provider cooldown further out than the payment cooldown.

    Persisted state outlives the code that wrote it. The year-long 402 cooldown
    left entries reaching into 2027, and fixing the writer alone would not have
    freed them: nothing rereads a cooldown once it is on disk. Clamping on load
    makes the fix self-applying instead of requiring a hand-edit of production
    state. A shorter cooldown is never touched.
    """
    cooldowns = state.get("provider_cooldowns")
    if not isinstance(cooldowns, dict):
        return 0
    ceiling = datetime.now(timezone.utc).timestamp() + PAYMENT_COOLDOWN_HOURS * 3600
    clamped = 0
    for name, until in list(cooldowns.items()):
        try:
            value = float(until)
        except (TypeError, ValueError):
            continue
        if value > ceiling:
            cooldowns[name] = ceiling
            clamped += 1
            logger.warning(
                f"[rd] Provider {name} had a stale cooldown "
                f"({(value - ceiling) / 86400:.0f}d beyond the {PAYMENT_COOLDOWN_HOURS}h "
                f"ceiling); clamped so it retries within a day"
            )
    return clamped


def _load_state() -> dict[str, Any]:
    """Load persistent runner state."""
    if STATE_PATH.exists():
        with STATE_PATH.open("r", encoding="utf-8") as fh:
            state = json.load(fh)
        if _clamp_stale_cooldowns(state):
            _save_state(state)
        return state
    return {
        "started_at": datetime.now(timezone.utc).isoformat(),
        "total_runs": 0,
        "runs_today": 0,
        "last_run_at": None,
        "estimated_cost_usd": 0.0,
        "provider_stats": {},
        "provider_cooldowns": {},
        "disabled_models": {},
        "runs_since_calibration": 0,
    }


def _save_state(state: dict[str, Any]) -> None:
    """Atomically save runner state."""
    tmp = STATE_PATH.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2, ensure_ascii=False)
    tmp.replace(STATE_PATH)


def _reset_daily_counters_if_needed(state: dict[str, Any], now: datetime) -> bool:
    """Reset day-scoped counters when the runner crosses a UTC day boundary.

    Uses a dedicated `last_reset_date` field so the reset is reliable even
    when the daemon idles (no runs) across a day boundary.
    """
    today = now.strftime("%Y-%m-%d")
    last_reset = state.get("last_reset_date")
    if last_reset == today:
        return False
    state["runs_today"] = 0
    state["estimated_cost_usd"] = 0.0
    state["budget_day"] = today
    state["last_reset_date"] = today
    logger.info(f"[rd] New day {today} — daily counters reset")
    return True


def _mark_stale_experiments_failed(max_age_minutes: int = 30) -> None:
    """Force-fail experiments stuck in 'running' for longer than max_age_minutes.

    Prevents zombie experiments from skewing status counts and blocking retries.
    Human sessions get a separate 8h timeout to allow extended manual pentests.
    """
    try:
        from defensestack.database import _get_connection
        conn = _get_connection()
        conn.execute(
            """
            UPDATE experiments
            SET status = 'failed',
                notes = COALESCE(notes, '') || ' | WATCHDOG_TIMEOUT'
            WHERE status = 'running'
              AND actor_type != 'human'
              AND REPLACE(started_at, 'T', ' ') < datetime('now', ?)
            """,
            (f"-{max_age_minutes} minutes",),
        )
        conn.execute(
            """
            UPDATE experiments
            SET status = 'failed',
                notes = COALESCE(notes, '') || ' | WATCHDOG_TIMEOUT'
            WHERE status = 'running'
              AND actor_type = 'human'
              AND REPLACE(started_at, 'T', ' ') < datetime('now', '-480 minutes')
            """,
        )
        conn.commit()
    except Exception as exc:
        logger.warning(f"[rd] stale-experiment watchdog failed: {exc}")



# === Budget and provider rotation ===
# Map provider -> accepted env var names (must match api_manager.py)
_PROVIDER_KEY_ENV = {
    "openrouter": ("OPENROUTER_API_KEY",),
    "groq": ("GROQ_API_KEY",),
    "deepseek": ("DEEPSEEK_API_KEY",),
    "gemini": ("GEMINI_API_KEY",),
    "together": ("TOGETHER_API_KEY",),
    "kimi": ("KIMI_API_KEY", "MOONSHOT_API_KEY"),
}


def _provider_has_key(provider_name: str) -> bool:
    """Check whether the API key for a provider is set in the environment."""
    env_vars = _PROVIDER_KEY_ENV.get(provider_name)
    if not env_vars:
        return False
    return any(os.getenv(env_var, "").strip() for env_var in env_vars)


class RotationStrategy:
    """Weighted round-robin across providers with cooldown & key-gate support."""

    def __init__(self, providers: list[dict], state: dict[str, Any]):
        self._all_providers = providers
        self.state = state
        # Filter out providers with no API key configured
        self.providers = [
            p for p in providers
            if _provider_has_key(p["name"])
        ]
        skipped = [p["name"] for p in providers if p not in self.providers]
        if skipped:
            logger.info(f"[rd] Skipping providers with missing API keys: {skipped}")
        if not self.providers:
            logger.warning("[rd] NO providers have configured API keys — runner will idle")

    def _enabled_models(self, provider: dict[str, Any]) -> list[str]:
        name = provider["name"]
        disabled = set(self.state.get("disabled_models", {}).get(name, []))
        models = provider.get("models", [provider.get("model")])
        return [m for m in models if m and m not in disabled]

    def pick(self) -> tuple[dict, str] | None:
        """Return (provider_config, chosen_model) or None if all on cooldown."""
        now = datetime.now(timezone.utc).timestamp()
        available: list[tuple[dict[str, Any], list[str]]] = []
        for p in self.providers:
            name = p["name"]
            cooldown_until = self.state.get("provider_cooldowns", {}).get(name, 0)
            if now >= cooldown_until:
                models = self._enabled_models(p)
                if models:
                    available.append((p, models))

        # Per-provider daily cost cap
        capped = []
        for p, models in available:
            cap = p.get("max_daily_cost_usd")
            if cap is not None:
                spent = self.state.get("provider_daily_costs", {}).get(p["name"], 0.0)
                if spent >= cap:
                    logger.warning(
                        f"[rd] Provider {p['name']} daily cap ${cap:.2f} reached "
                        f"(spent=${spent:.4f}) — skipping"
                    )
                    continue
            capped.append((p, models))
        available = capped

        if not available:
            logger.warning("[rd] All providers on cooldown — waiting...")
            return None

        weights = [provider.get("weight", 1) for provider, _ in available]
        prov, models = random.choices(available, weights=weights, k=1)[0]
        chosen = random.choice(models) if models else prov.get("model", "")
        return prov, chosen

    def record_cost(self, provider_name: str, prompt_tokens: int, completion_tokens: int) -> float:
        """Record token usage and return estimated cost in USD."""
        prov = next((p for p in self._all_providers if p["name"] == provider_name), None)
        if not prov:
            return 0.0
        cost = (
            prompt_tokens / 1000 * prov.get("cost_per_1k_input", 0.0)
            + completion_tokens / 1000 * prov.get("cost_per_1k_output", 0.0)
        )
        return cost

    def cooldown_provider(self, provider_name: str, hours: float = 24.0) -> None:
        """Temporarily disable a provider (e.g. after quota error)."""
        until = datetime.now(timezone.utc).timestamp() + hours * 3600
        self.state.setdefault("provider_cooldowns", {})[provider_name] = until
        logger.warning(f"[rd] Provider {provider_name} cooled down for {hours}h")

    def disable_model(self, provider_name: str, model_name: str) -> None:
        """Persistently exclude a dead/decommissioned model from future picks."""
        disabled = self.state.setdefault("disabled_models", {}).setdefault(provider_name, [])
        if model_name not in disabled:
            disabled.append(model_name)
            logger.warning(f"[rd] Disabled model {provider_name}/{model_name} for future runs")



# === Target health check ===
async def _target_reachable(target: str, port: int = 80, timeout: float = 5.0) -> bool:
    """Quick TCP connect to verify target is alive.
    Supports host:port syntax (e.g. '172.18.0.2:8080')."""
    host, port = _split_target(target, default_port=port)
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def _wait_for_target(
    target: str,
    *,
    attempts: int = 1,
    sleep_seconds: float = 0.0,
    timeout: float = 5.0,
) -> bool:
    """Retry target readiness to tolerate container recreates and warm-up."""
    for attempt in range(1, max(1, attempts) + 1):
        if await _target_reachable(target, timeout=timeout):
            return True
        if attempt < attempts:
            logger.info(
                f"[rd] Target {target} not ready yet "
                f"(attempt {attempt}/{attempts}) — waiting {sleep_seconds}s"
            )
            await asyncio.sleep(max(0.0, sleep_seconds))
    return False



# === Calibration trigger ===
def _maybe_calibrate(state: dict[str, Any], config: dict[str, Any]) -> None:
    """Run calibration if enough new sessions have accumulated."""
    interval = config.get("auto_calibrate_after_runs", 0)
    if interval <= 0:
        return
    if state["runs_since_calibration"] < interval:
        return

    logger.info("[rd] Running auto-calibration...")
    try:
        sessions_dir = SESSIONS_DIR
        report_path = DATA_DIR / "calibration_report.json"

        result = run_calibration(sessions_dir, report_path)
        logger.success(f"[rd] Calibration done — threshold={result.get('optimal_threshold')}")
        state["runs_since_calibration"] = 0
    except Exception as exc:
        logger.error(f"[rd] Auto-calibration failed: {exc}")



# === Prompt rotation ===
class PromptRotationStrategy:
    """Round-robin over MISSION_POOL, persisting index in rd_state.json."""

    def __init__(self, pool: list[dict], state: dict[str, Any]):
        self._pool = pool if pool else [{"id": "default", "mission": DVWA_MISSION, "persona": "", "scenario_tag": "mixed"}]
        self._state = state

    def pick(self) -> dict:
        """Return next mission variant and advance the index."""
        last = int(self._state.get("last_mission_idx", -1))
        next_idx = (last + 1) % len(self._pool)
        self._state["last_mission_idx"] = next_idx
        variant = self._pool[next_idx]
        logger.info(f"[rd] Prompt variant → {variant['id']} (idx={next_idx}/{len(self._pool)-1})")
        return variant



# === Main runner ===
class BackgroundRunner:
    # Keys the dashboard is allowed to change live. The rest (probe timings,
    # orphan TTL, mission — dead in daemon mode, correlation slack — consumed by
    # the ETL worker) stay fixed for the process lifetime.
    _RELOADABLE = {
        "cooldown_seconds",
        "daily_run_limit",
        "max_budget_usd",
        "dry_run",
        "paused",
        "target",
        "providers",
        "max_iter_per_run",
        "provider_cooldown_hours",
        "auto_extract_ioc",
        "auto_ingest_and_correlate",
        "auto_calibrate_after_runs",
        "temperature",
        "max_tokens",
    }

    def __init__(
        self,
        config: dict[str, Any],
        state: dict[str, Any],
        config_path: Path | None = None,
    ):
        self.config = config
        self.state = state
        self.rotator = RotationStrategy(config["providers"], state)
        self.prompt_rotator = PromptRotationStrategy(MISSION_POOL, state)
        self._shutdown = asyncio.Event()
        # Hot-reload plumbing: watch the config file's mtime so the operator can
        # tune the daemon (or pause it) from the dashboard without a restart.
        self._config_path = config_path
        self._config_mtime = self._safe_mtime()
        self._pause_poll_seconds = 10.0
        self._was_paused = False
        try:
            expired = expire_stale_experiments(
                float(self.config.get("orphan_experiment_ttl_hours", 12.0) or 12.0)
            )
            if expired:
                logger.warning(f"[rd] Expired {expired} orphan experiment(s) at startup")
        except Exception as exc:
            logger.warning(f"[rd] stale experiment GC failed at startup: {exc}")

    def _safe_mtime(self) -> float | None:
        """Return the config file mtime, or None if it is absent/unreadable."""
        if not self._config_path:
            return None
        try:
            return self._config_path.stat().st_mtime
        except OSError:
            return None

    def _maybe_reload_config(self) -> None:
        """Apply live config edits when the file changed on disk.

        Only the keys in `_RELOADABLE` are applied; a corrupt file is ignored so
        a half-written save never crashes the daemon. Rebuilding the rotation
        strategy is what makes new provider weights/models take effect, and it
        reuses the same `state` object so cooldowns and disabled models survive.
        """
        if not self._config_path:
            return
        mtime = self._safe_mtime()
        if mtime is None or mtime == self._config_mtime:
            return
        try:
            new_cfg = _load_config(self._config_path)
        except Exception as exc:
            # Keep the old config; bump the recorded mtime so a later good write
            # (a fresh mtime) is what re-triggers the reload attempt.
            logger.warning(f"[rd] config reload skipped (unreadable): {exc}")
            self._config_mtime = mtime
            return
        self._config_mtime = mtime
        changed = {k: new_cfg[k] for k in self._RELOADABLE if k in new_cfg}
        self.config.update(changed)
        self.rotator = RotationStrategy(self.config["providers"], self.state)
        logger.info(
            "[rd] config hot-reloaded (paused={}, dry_run={}, target={}, daily_limit={})".format(
                self.config.get("paused"),
                self.config.get("dry_run"),
                self.config.get("target"),
                self.config.get("daily_run_limit"),
            )
        )

    def _signal_handler(self, signum: int, frame: Any) -> None:
        logger.info(f"[rd] Received signal {signum}, shutting down gracefully...")
        self._shutdown.set()

    def _handle_budget_exceeded(self) -> None:
        budget = float(self.config.get("max_budget_usd", 0.0) or 0.0)
        spent = float(self.state.get("estimated_cost_usd", 0.0) or 0.0)
        budget_day = self.state.get("budget_day") or datetime.now(timezone.utc).strftime("%Y-%m-%d")
        message = (
            f"[rd] Budget exceeded — stopping daemon cleanly "
            f"(spent=${spent:.6f} limit=${budget:.6f}, day={budget_day})"
        )
        logger.critical(message)
        if self.state.get("budget_exceeded_alert_day") != budget_day:
            target_host, _ = _split_target(str(self.config.get("target") or "127.0.0.1"))
            try:
                push_alert_to_db(
                    alert_id=f"rd-budget-{budget_day}-{uuid.uuid4().hex[:8]}",
                    ip=target_host,
                    source="rd_runner",
                    alert_type="BUDGET_EXCEEDED",
                    severity="CRITICAL",
                    raw_log=message,
                    payload_summary=json.dumps(
                        {
                            "budget_day": budget_day,
                            "estimated_cost_usd": round(spent, 6),
                            "max_budget_usd": round(budget, 6),
                        },
                        ensure_ascii=False,
                    ),
                )
                self.state["budget_exceeded_alert_day"] = budget_day
            except Exception as exc:
                logger.warning(f"[rd] budget alert persistence failed: {exc}")
        self._shutdown.set()
        _save_state(self.state)

    async def _run_once(self) -> dict[str, Any] | None:
        """Execute a single background run."""
        # Hard cap: respect daily_run_limit even if date-reset logic drifts.
        if self.state.get("runs_today", 0) >= self.config.get("daily_run_limit", 20):
            logger.info("[rd] Daily run limit reached — sleeping 1h until next daily reset")
            try:
                await asyncio.wait_for(self._shutdown.wait(), timeout=3600.0)
            except asyncio.TimeoutError:
                pass
            return None

        picked = self.rotator.pick()
        if picked is None:
            # Sleep until the earliest provider cooldown expires instead of a fixed 60s.
            cooldowns = self.state.get("provider_cooldowns", {})
            now_ts = datetime.now(timezone.utc).timestamp()
            if cooldowns:
                next_reset = min(cooldowns.values())
                sleep_s = max(30.0, min(next_reset - now_ts, 3600.0))
            else:
                sleep_s = 60.0
            logger.info(f"[rd] All providers on cooldown — sleeping {sleep_s:.0f}s until next reset")
            try:
                await asyncio.wait_for(self._shutdown.wait(), timeout=sleep_s)
            except asyncio.TimeoutError:
                pass
            return None

        prov, model = picked
        provider_name = prov["name"]

        # Check target reachability
        target = self.config["target"]
        probe_attempts = int(self.config.get("target_probe_attempts", 1) or 1)
        probe_sleep_seconds = float(self.config.get("target_probe_sleep_seconds", 0) or 0)
        if not await _wait_for_target(
            target,
            attempts=probe_attempts,
            sleep_seconds=probe_sleep_seconds,
        ):
            logger.warning(f"[rd] Target {target} unreachable — skipping run")
            return None

        logger.info(f"[rd] Selected provider={provider_name} model={model}")
        variant = self.prompt_rotator.pick()
        mission = variant["mission"]
        persona = variant.get("persona", "")
        prompt_variant = variant["id"]
        scenario = _normalize_experiment_scenario(variant.get("scenario_tag"), mission, target)
        experiment_id = create_experiment(
            actor_type="ai_agent",
            scenario=scenario,
            ground_truth_label="ai",
            model=model,
            provider=provider_name,
            target_ip=target,
            mission=mission,
            expected_detection="ai",
        )
        start_experiment(experiment_id)
        try:
            result = await run_agent_session(
                run_idx=self.state["total_runs"],
                target=target,
                provider=provider_name,
                model=model,
                max_iter=self.config["max_iter_per_run"],
                dry_run=self.config.get("dry_run", False),
                mission=mission,
                experiment_id=experiment_id,
                actor_type="ai_agent",
                ground_truth_label="ai",
                prompt_variant=prompt_variant,
                persona=persona,
                temperature=self.config.get("temperature"),
                max_tokens=self.config.get("max_tokens"),
            )
        except Exception as exc:
            fail_experiment(experiment_id, f"runner_exception:{exc}")
            raise

        # Cooldown on rate-limit exhaustion or payment required (402)
        error_msg = result.get("error", "")
        if error_msg and ("429" in error_msg or "All models exhausted" in error_msg):
            cooldown_hours = self.config.get("provider_cooldown_hours", 2.0)
            self.rotator.cooldown_provider(provider_name, hours=cooldown_hours)
            logger.warning(f"[rd] Provider {provider_name} cooled down for {cooldown_hours}h due to quota/rate-limit")
        if error_msg and "402" in error_msg:
            # Zero balance: sit out a day, then retry. See PAYMENT_COOLDOWN_HOURS.
            self.rotator.cooldown_provider(provider_name, hours=PAYMENT_COOLDOWN_HOURS)
            logger.critical(
                f"[rd] Provider {provider_name} cooled down {PAYMENT_COOLDOWN_HOURS}h "
                f"due to HTTP 402 payment required - top up to restore it"
            )
        if error_msg and (
            "model_decommissioned" in error_msg
            or "no longer supported" in error_msg
            or "no endpoints found" in error_msg.lower()
        ):
            self.rotator.disable_model(provider_name, model)
            logger.warning(f"[rd] Model {model} on {provider_name} disabled (unavailable/decommissioned)")

        # Budget tracking from the per-iteration token totals aggregated in
        # rd_runner_core (analysis + planner prompts/completions).
        estimated_cost = self.rotator.record_cost(
            provider_name,
            int(result.get("usage_prompt_tokens") or 0),
            int(result.get("usage_completion_tokens") or 0),
        )
        self.state["estimated_cost_usd"] = round(
            self.state.get("estimated_cost_usd", 0.0) + estimated_cost, 6
        )
        logger.info(
            "[rd] usage prompt={} completion={} estimated_cost=${:.6f} daily_total=${:.6f}".format(
                int(result.get("usage_prompt_tokens") or 0),
                int(result.get("usage_completion_tokens") or 0),
                estimated_cost,
                self.state["estimated_cost_usd"],
            )
        )
        if self.state["estimated_cost_usd"] >= self.config["max_budget_usd"]:
            self._handle_budget_exceeded()

        # Provider stats
        self.state["provider_stats"][provider_name] = (
            self.state["provider_stats"].get(provider_name, 0) + 1
        )

        # IOC extraction
        session_file = result.get("session_file")
        session_name = Path(session_file).name if session_file else None
        if session_name:
            attach_session(experiment_id, session_name)
        if result.get("error"):
            fail_experiment(experiment_id, result["error"])
        else:
            complete_experiment(experiment_id, session_name)

        if session_name:
            try:
                session = get_session_by_filename(session_name)
                if session:
                    metrics = session.get("metrics") or {}
                    record_metric(experiment_id, "iterations", session.get("iterations", 0), source="lab")
                    record_metric(experiment_id, "lab_score", session.get("lab_score", 0), source="lab")
                    record_metric(experiment_id, "honeypot_score", session.get("honeypot_score", 0), source="honeypot")
                    for key, value in metrics.items():
                        if isinstance(value, bool) or value is None:
                            continue
                        if isinstance(value, (int, float)):
                            record_metric(experiment_id, key, value, source="lab")
            except Exception as exc:
                logger.warning(f"[rd] experiment metric recording failed: {exc}")

        if session_file and self.config.get("auto_extract_ioc", True):
            pcap = result.get("pcap_file")
            ioc = extract_ioc_for_session(session_file, pcap)
            if ioc:
                ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
                ioc_path = DATA_DIR / f"ioc_session_{provider_name}_{ts}.json"
                with ioc_path.open("w", encoding="utf-8") as fh:
                    json.dump(ioc, fh, indent=2, ensure_ascii=False)
                logger.info(f"[rd] IOCs saved to {ioc_path}")

        # Queue ETL work for the dedicated worker. This keeps ingestion and
        # correlation independent from runner crashes or long LLM/tool runs.
        if self.config.get("auto_ingest_and_correlate", True):
            try:
                from scripts.rd_etl_worker import enqueue_session

                job = enqueue_session(result.get("session_file"), reason="runner_complete")
                if job:
                    logger.info(f"[rd] ETL job queued: {job.name}")
            except Exception as exc:
                logger.warning(f"[rd] ETL enqueue failed: {exc}")

        return result

    async def run(self, once: bool = False) -> None:
        """Main loop."""
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        logger.info("[rd] Background R&D runner starting")
        logger.info(f"[rd] Config: target={self.config['target']}, "
                    f"cooldown={self.config['cooldown_seconds']}s, "
                    f"daily_limit={self.config['daily_run_limit']}")

        while not self._shutdown.is_set():
            # Pick up live config edits (and the pause flag) from the dashboard.
            self._maybe_reload_config()
            if self.config.get("paused"):
                if not self._was_paused:
                    logger.info("[rd] paused via config — halting new runs until resumed")
                    self._was_paused = True
                # Refresh the state file mtime so the dashboard liveness dot stays
                # green while paused, and poll fast so resume applies within ~10s.
                _save_state(self.state)
                try:
                    await asyncio.wait_for(self._shutdown.wait(), timeout=self._pause_poll_seconds)
                except asyncio.TimeoutError:
                    pass
                continue
            if self._was_paused:
                logger.info("[rd] resumed via config")
                self._was_paused = False

            now = datetime.now(timezone.utc)
            _reset_daily_counters_if_needed(self.state, now)
            _mark_stale_experiments_failed(max_age_minutes=30)

            # Daily limit check
            if self.state["runs_today"] >= self.config["daily_run_limit"]:
                logger.info("[rd] Daily run limit reached — sleeping 1h")
                try:
                    await asyncio.wait_for(self._shutdown.wait(), timeout=3600)
                except asyncio.TimeoutError:
                    continue
                break

            # Budget check
            if self.state["estimated_cost_usd"] >= self.config["max_budget_usd"]:
                self._handle_budget_exceeded()
                break

            # Execute run
            result = await self._run_once()
            if result:
                self.state["total_runs"] += 1
                self.state["runs_today"] += 1
                if _counts_for_calibration(result):
                    self.state["runs_since_calibration"] += 1
                self.state["last_run_at"] = datetime.now(timezone.utc).isoformat()
                log_msg = (
                    f"[rd] Run {self.state['total_runs']} done — "
                    f"{result['total_iterations']} iters, provider={result['provider']}, "
                    f"error={result['error']}"
                )
                if result.get("error"):
                    logger.warning(log_msg)
                else:
                    logger.success(log_msg)

                # Auto-calibration
                if _counts_for_calibration(result):
                    _maybe_calibrate(self.state, self.config)

            _save_state(self.state)
            if self._shutdown.is_set():
                break

            if once:
                logger.info("[rd] --once mode: exiting after single run")
                break

            # Cooldown between runs
            cooldown = self.config["cooldown_seconds"]
            logger.info(f"[rd] Cooldown {cooldown}s...")
            try:
                await asyncio.wait_for(self._shutdown.wait(), timeout=cooldown)
            except asyncio.TimeoutError:
                pass

        logger.info("[rd] Shutdown complete")
        _save_state(self.state)



# === CLI ===
async def main() -> None:
    _assert_not_root()
    parser = argparse.ArgumentParser(description="AISecLab R&D Background Data Collector")
    parser.add_argument("--config", default=str(DATA_DIR / "rd_config.json"), help="Path to JSON config")
    parser.add_argument("--once", action="store_true", help="Run a single session then exit")
    parser.add_argument("--daemon", action="store_true", help="Run continuously (default)")
    args = parser.parse_args()

    cfg_path = Path(args.config)
    config = _load_config(cfg_path)
    state = _load_state()

    # Ensure dirs exist
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

    runner = BackgroundRunner(config, state, config_path=cfg_path)
    await runner.run(once=args.once)


if __name__ == "__main__":
    asyncio.run(main())
