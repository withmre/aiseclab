"""
calibration_source.py: single source of truth for the active AI-score threshold.

`data/calibration_state.json` is authoritative: it holds the active threshold,
the pending candidate, and the promotion history. `data/calibrated_threshold.json`
is a read-only mirror kept for backward compatibility with older consumers; it is
never written independently, so the two files cannot drift apart.

Every reader (scoring, ingester, dashboard, research API, calibration CLI) goes
through this module. Nothing else may hard-code a threshold default.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loguru import logger

from project_paths import DATA_DIR as _PROJECT_DATA_DIR

DATA_DIR = _PROJECT_DATA_DIR

STATE_FILENAME = "calibration_state.json"
MIRROR_FILENAME = "calibrated_threshold.json"

# Conservative default used only when no calibration has ever been persisted.
DEFAULT_AI_SCORE_THRESHOLD = 70.0

# Callers on the hot path (dashboard row coloring) hit this many times per
# request, so reads are cached per state file for a short window.
CACHE_TTL_SECONDS = 60.0

_CACHE: dict[str, tuple[float, float]] = {}


def _resolve_dir(data_dir: Path | str | None) -> Path:
    return Path(data_dir) if data_dir is not None else DATA_DIR


def state_path(data_dir: Path | str | None = None) -> Path:
    return _resolve_dir(data_dir) / STATE_FILENAME


def mirror_path(data_dir: Path | str | None = None) -> Path:
    return _resolve_dir(data_dir) / MIRROR_FILENAME


def default_state() -> dict[str, Any]:
    """Structure written when no calibration state exists yet."""
    return {
        "active_threshold": DEFAULT_AI_SCORE_THRESHOLD,
        "active_approved_at": None,
        "active_approved_by": None,
        "candidate_threshold": None,
        "candidate_computed_at": None,
        "candidate_samples_human": 0,
        "candidate_samples_ai": 0,
        "candidate_auc": None,
        "promotion_status": "no_candidate",
        "promotion_history": [],
    }


def invalidate_cache() -> None:
    """Drop every cached threshold (call after any write, and from tests)."""
    _CACHE.clear()


def _read_state_file(data_dir: Path | str | None = None) -> dict[str, Any] | None:
    """Raw state read. None means "no usable state on disk", which is what lets
    read_active_threshold fall through to the legacy mirror."""
    path = state_path(data_dir)
    if not path.exists():
        return None
    try:
        state = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(state, dict):
            return state
        logger.warning(f"[calibration] {path} is not an object, using defaults")
    except Exception:
        logger.opt(exception=True).warning(f"[calibration] Unreadable {path}, using defaults")
    return None


def load_state(data_dir: Path | str | None = None) -> dict[str, Any]:
    """Return the persisted calibration state, seeded from the mirror if needed.

    The default structure alone is not a safe answer when the state file is
    missing or carries no usable active value. read_active_threshold still
    resolves the approved threshold from the derived mirror in that situation,
    so handing back the module default here makes the two functions disagree,
    and every caller that loads-then-saves writes the default over an approved
    value.

    That is not hypothetical. With the state file lost and the mirror intact at
    an approved 13.0, a calibration run rewrote both files to 70.0 while logging
    "Active threshold (70.0) retained": it read the default, believed it, and
    persisted it. Seeding from read_active_threshold makes the two paths agree
    by construction, which is the single-source property this module exists for.
    """
    state = _read_state_file(data_dir)
    if state is None:
        state = default_state()
        state["active_threshold"] = read_active_threshold(data_dir)
        return state

    active = state.get("active_threshold")
    if not isinstance(active, (int, float)) or isinstance(active, bool):
        state["active_threshold"] = read_active_threshold(data_dir)

    # Four call sites append to promotion_history directly, and only
    # set_active_threshold checks the type first. A hand-edited or truncated
    # state file without the key raises KeyError inside the approve and reject
    # paths, which are the operator's only controls over the threshold.
    if not isinstance(state.get("promotion_history"), list):
        state["promotion_history"] = []
    return state


def save_state(state: dict[str, Any], data_dir: Path | str | None = None) -> None:
    """Persist the state and re-sync the legacy mirror from it."""
    target = _resolve_dir(data_dir)
    target.mkdir(parents=True, exist_ok=True)
    state_path(target).write_text(
        json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8"
    )
    active = state.get("active_threshold")
    if isinstance(active, (int, float)):
        _write_mirror(
            float(active),
            applied_from=str(state.get("promotion_status") or "calibration_state"),
            data_dir=target,
        )
    invalidate_cache()


def _write_mirror(value: float, applied_from: str, data_dir: Path | str | None = None) -> None:
    """Refresh the backward-compatibility mirror. Derived, never authoritative."""
    path = mirror_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "ai_score_threshold": value,
                "applied_from": applied_from,
                "applied_at": datetime.now(timezone.utc).isoformat(),
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )


def read_active_threshold(data_dir: Path | str | None = None) -> float:
    """Uncached read: state file, then legacy mirror, then the default.

    The mirror is only consulted when the state file is missing, which happens
    on an environment that has not been migrated yet.
    """
    state = _read_state_file(data_dir)
    if state is not None:
        active = state.get("active_threshold")
        if isinstance(active, (int, float)) and not isinstance(active, bool):
            return float(active)

    legacy = mirror_path(data_dir)
    if legacy.exists():
        try:
            data = json.loads(legacy.read_text(encoding="utf-8"))
            value = data.get("ai_score_threshold")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                logger.warning(
                    f"[calibration] No active threshold in {STATE_FILENAME}, "
                    f"falling back to legacy {MIRROR_FILENAME}"
                )
                return float(value)
        except Exception:
            logger.opt(exception=True).warning(f"[calibration] Unreadable {legacy}")

    return DEFAULT_AI_SCORE_THRESHOLD


def get_active_threshold(
    data_dir: Path | str | None = None, use_cache: bool = True
) -> float:
    """Active AI-score threshold, cached per state file for CACHE_TTL_SECONDS."""
    if not use_cache:
        return read_active_threshold(data_dir)

    key = str(state_path(data_dir))
    cached = _CACHE.get(key)
    now = time.monotonic()
    if cached is not None and now - cached[1] < CACHE_TTL_SECONDS:
        return cached[0]

    value = read_active_threshold(data_dir)
    _CACHE[key] = (value, now)
    return value


def set_active_threshold(
    value: float,
    approved_by: str,
    reason: str,
    status: str = "approved",
    data_dir: Path | str | None = None,
) -> float:
    """Activate a threshold: update the state, append history, re-sync the mirror."""
    value = float(value)
    state = load_state(data_dir)
    state["active_threshold"] = value
    state["active_approved_at"] = datetime.now(timezone.utc).isoformat()
    state["active_approved_by"] = approved_by
    state["promotion_status"] = status
    history = state.get("promotion_history")
    if not isinstance(history, list):
        history = []
    history.append(
        {
            "threshold": value,
            "status": status,
            "reason": reason,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )
    state["promotion_history"] = history
    save_state(state, data_dir)
    logger.info(f"[calibration] Active threshold set to {value} by {approved_by} ({reason})")
    return value
